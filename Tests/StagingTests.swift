import CryptoKit
import Darwin
import XCTest
import Synchronization

/// The extension's store of configurations staged over XPC: what a start's unauthenticated options can name.
final class StagingTests: XCTestCase {
    private typealias OwnerObserver = RenewalOwnerObserver

    private final class FakeInstallService: InstallStampService {
        enum Failure: Error { case start }

        var failStart = false
        private(set) var configs: [String] = []
        private(set) var stops = 0

        func startOrReload(_ config: String) throws {
            configs.append(config)
            if failStart { throw Failure.start }
        }

        func stop() throws { stops += 1 }
    }

    func testInstallStampCountsIdenticalConfigTwice() throws {
        let recorder = InstallStampRecorder()
        let service = FakeInstallService()
        let config = "{}"
        XCTAssertNil(recorder.current)

        try recorder.startOrReload(config, on: service)
        let first = try XCTUnwrap(recorder.current)
        try recorder.startOrReload(config, on: service)
        let second = try XCTUnwrap(recorder.current)

        XCTAssertEqual(service.configs, [config, config])
        XCTAssertEqual(first.processSession, second.processSession)
        XCTAssertEqual(first.starts, 1)
        XCTAssertEqual(second.starts, 2)
        XCTAssertNotEqual(first, second)
    }

    func testInstallStampClearsWithoutCountingThrowOrStop() throws {
        let recorder = InstallStampRecorder()
        let service = FakeInstallService()

        try recorder.startOrReload("{}", on: service)
        let first = try XCTUnwrap(recorder.current)
        service.failStart = true
        XCTAssertThrowsError(try recorder.startOrReload("{}", on: service)) { error in
            XCTAssertEqual(error as? FakeInstallService.Failure, .start)
        }
        XCTAssertNil(recorder.current)

        service.failStart = false
        try recorder.startOrReload("{}", on: service)
        let second = try XCTUnwrap(recorder.current)
        XCTAssertEqual(second.starts, first.starts + 1)

        try recorder.stop(on: service)
        XCTAssertEqual(service.stops, 1)
        XCTAssertNil(recorder.current)

        try recorder.startOrReload("{}", on: service)
        let third = try XCTUnwrap(recorder.current)
        XCTAssertEqual(third.starts, second.starts + 1)
        XCTAssertEqual(third.processSession, first.processSession)
    }

    func testInstallStampDiffersAcrossProcessRestarts() throws {
        func firstInstallInNewProcess() throws -> InstallStamp {
            let recorder = InstallStampRecorder()
            try recorder.startOrReload("{}", on: FakeInstallService())
            return try XCTUnwrap(recorder.current)
        }

        let before = try firstInstallInNewProcess()
        let after = try firstInstallInNewProcess()
        XCTAssertEqual(before.starts, after.starts)
        XCTAssertNotEqual(before.processSession, after.processSession)
        XCTAssertNotEqual(before, after)
    }

    private func trialBasis() -> Staging.TrialBasis {
        .testing(session: UUID(), uid: Self.fixtureOwnerUID, install: .init(processSession: UUID(), starts: 1),
              publication: .init(namespace: UUID(), generation: 1, nonce: UUID()))
    }

    func testStartRejectsTrialToken() throws {
        let s = Staging(), basis = trialBasis()
        let ordinary = try s.stage("ordinary", persist: true, uid: basis.uid, epoch: 0)
        let trial = try XCTUnwrap(s.stageTrial("trial", replacing: basis, epoch: 0))
        let startToken = try XCTUnwrap(Staging.token(in: ["token": trial.token, "persist": true]))

        XCTAssertNil(s.take(startToken))
        XCTAssertFalse(s.takeTrial(trial.token, ticket: trial.ticket, current: basis))
        XCTAssertEqual(s.take(ordinary.token)?.persist, true)
    }

    func testRejectedTrialStampRestoresAuthorizedPredecessor() throws {
        for superseded in [false, true] {
            let s = Staging(), basis = trialBasis()
            let trial = try XCTUnwrap(s.stageTrial("trial", replacing: basis, epoch: 0))
            XCTAssertTrue(s.takeTrial(trial.token, ticket: trial.ticket, current: basis))
            let winner = SealedPolicy.PublicationRecord.ID(namespace: basis.publication.namespace, generation: 2, nonce: UUID())
            var publication = basis.publication
            var config = "predecessor"
            let result = Result {
                try s.swapTrial(trial.ticket, current: basis, authorized: { publication }, install: { entry in
                    config = entry.config
                    if superseded {
                        publication = winner
                        config = "winner"
                    }
                    return .init(processSession: basis.install.processSession, starts: basis.install.starts + 2)
                }, restore: { predecessor in
                    XCTAssertEqual(predecessor, basis)
                    config = "predecessor"
                })
            }
            if superseded {
                XCTAssertThrowsError(try result.get()) { error in
                    XCTAssertTrue(error is Staging.TrialSwapNeedsReconciliation)
                }
            } else {
                XCTAssertNil(try result.get())
                XCTAssertNotNil(try s.stageTrial("next", replacing: basis, epoch: 0))
            }
            XCTAssertEqual(config, superseded ? "winner" : "predecessor")
        }
    }

    func testRefusedTrialStampWithChangedPublicationKeepsRestorationClaim() async throws {
        let s = Staging(), basis = trialBasis()
        let trial = try XCTUnwrap(s.stageTrial("trial", replacing: basis, epoch: 0))
        XCTAssertTrue(s.takeTrial(trial.token, ticket: trial.ticket, current: basis))
        let stamp = InstallStamp(processSession: basis.install.processSession, starts: basis.install.starts + 2)
        let winner = SealedPolicy.PublicationRecord.ID(namespace: basis.publication.namespace, generation: 2, nonce: UUID())
        var publication = basis.publication
        var liveStamp = basis.install
        let claim = Staging.TrialRun.testing(ticket: trial.ticket, stamp: stamp)
        XCTAssertThrowsError(try s.swapTrial(trial.ticket, current: basis, authorized: { publication }, install: { _ in
            liveStamp = stamp
            publication = winner
            return liveStamp
        }, restore: { _ in XCTFail("The prior publication is no longer authorized") }))
        XCTAssertEqual(liveStamp, stamp)

        XCTAssertFalse(s.mayCheckTrial(trial.ticket, running: claim, authorized: basis.publication))
        XCTAssertNil(s.takeTrialRestoration(trial.ticket, running: claim, authorized: winner))
        let stillRunning = Staging.TrialBasis.testing(session: basis.session, uid: basis.uid, install: stamp, publication: winner)
        XCTAssertNil(try s.stageTrial("next", replacing: stillRunning, epoch: 0))
        enum Watchdog: Error { case armed }
        do {
            _ = try await s.waitForTrialExpiry(trial.ticket) { _ in throw Watchdog.armed }
            XCTFail("The refused install must be tracked by the watchdog")
        } catch Watchdog.armed {
        }
    }

    func testFailedTrialSwapReportsInstallAndRestoreErrors() throws {
        enum Failure: Error { case install, restore }
        let s = Staging(), basis = trialBasis()
        let trial = try XCTUnwrap(s.stageTrial("trial", replacing: basis, epoch: 0))
        XCTAssertTrue(s.takeTrial(trial.token, ticket: trial.ticket, current: basis))
        XCTAssertThrowsError(try s.swapTrial(trial.ticket, current: basis, authorized: { basis.publication },
                                             install: { _ in throw Failure.install },
                                             restore: { _ in throw Failure.restore })) { error in
            let failure = error as? Staging.TrialSwapFailure
            XCTAssertEqual(failure?.install as? Failure, .install)
            XCTAssertEqual(failure?.restore as? Failure, .restore)
        }
    }

    func testTrialTakeAndSwapRecheckAuthority() throws {
        let s = Staging(), basis = trialBasis()
        let otherSession = Staging.TrialBasis.testing(session: UUID(), uid: basis.uid, install: basis.install,
                                              publication: basis.publication)
        let nextInstall = InstallStamp(processSession: basis.install.processSession, starts: 2)
        let changedRun = Staging.TrialBasis.testing(session: basis.session, uid: basis.uid, install: nextInstall,
                                            publication: basis.publication)
        let stale = try XCTUnwrap(s.stageTrial("trial", replacing: basis, epoch: 0))
        XCTAssertFalse(s.takeTrial(stale.token, ticket: stale.ticket, current: otherSession))

        let trial = try XCTUnwrap(s.stageTrial("trial", replacing: basis, epoch: 0))
        XCTAssertFalse(s.takeTrial(trial.token, ticket: stale.ticket, current: basis))
        let taken = try XCTUnwrap(s.stageTrial("trial", replacing: basis, epoch: 0))
        XCTAssertTrue(s.takeTrial(taken.token, ticket: taken.ticket, current: basis))
        XCTAssertFalse(s.takeTrial(taken.token, ticket: taken.ticket, current: basis))
        XCTAssertNil(s.beginTrialSwap(stale.ticket, current: basis))
        XCTAssertNil(s.beginTrialSwap(taken.ticket, current: changedRun))
        XCTAssertNil(s.beginTrialSwap(taken.ticket, current: basis))

        let fresh = try XCTUnwrap(s.stageTrial("trial", search: "net.example", replacing: basis, epoch: 0))
        XCTAssertTrue(s.takeTrial(fresh.token, ticket: fresh.ticket, current: basis))
        let entry = try XCTUnwrap(s.beginTrialSwap(fresh.ticket, current: basis))
        XCTAssertEqual(entry.config, "trial")
        XCTAssertEqual(entry.search, "net.example")
        XCTAssertEqual(entry.revision, Staging.revision("trial", search: "net.example"))
        XCTAssertFalse(entry.persist)
        XCTAssertNil(s.beginTrialSwap(fresh.ticket, current: basis))
        XCTAssertNil(s.finishTrialSwap(fresh.ticket, installed: basis.install))
        XCTAssertNil(s.finishTrialSwap(fresh.ticket, installed: nextInstall))
    }

    func testCancelledTrialInstallCannotEnableSuccessorChecks() throws {
        let s = Staging(), basis = trialBasis()
        let nextInstall = InstallStamp(processSession: basis.install.processSession, starts: 2)
        let old = try XCTUnwrap(s.stageTrial("trial", replacing: basis, epoch: 0))
        XCTAssertTrue(s.takeTrial(old.token, ticket: old.ticket, current: basis))
        XCTAssertNotNil(s.beginTrialSwap(old.ticket, current: basis))
        s.cancelTrial(old.ticket)
        XCTAssertNil(try s.stageTrial("trial", replacing: basis, epoch: 0))
        XCTAssertNil(s.finishTrialSwap(old.ticket, installed: nil))

        let successor = try XCTUnwrap(s.stageTrial("trial", replacing: basis, epoch: 0))
        XCTAssertTrue(s.takeTrial(successor.token, ticket: successor.ticket, current: basis))
        XCTAssertNotNil(s.beginTrialSwap(successor.ticket, current: basis))
        XCTAssertNil(s.finishTrialSwap(old.ticket, installed: nextInstall))
        XCTAssertFalse(s.mayCheckTrial(successor.ticket, running: nil, authorized: basis.publication))

        let running = try XCTUnwrap(s.finishTrialSwap(successor.ticket, installed: nextInstall))
        s.cancelTrial(old.ticket)
        XCTAssertTrue(s.mayCheckTrial(successor.ticket, running: running, authorized: basis.publication))
        XCTAssertFalse(s.mayCheckTrial(old.ticket, running: running, authorized: basis.publication))
    }

    func testStaleBasisFromAnotherSessionCannotReplaceASwappingOrRunningTrial() throws {
        let s = Staging(), basis = trialBasis()
        let other = Staging.TrialBasis.testing(session: UUID(), uid: basis.uid, install: basis.install,
                                       publication: basis.publication)
        let trial = try XCTUnwrap(s.stageTrial("trial", replacing: basis, epoch: 0))
        XCTAssertTrue(s.takeTrial(trial.token, ticket: trial.ticket, current: basis))
        XCTAssertNotNil(s.beginTrialSwap(trial.ticket, current: basis))
        XCTAssertNil(try s.stageTrial("stale", replacing: other, epoch: 0), "swapping")
        let nextInstall = InstallStamp(processSession: basis.install.processSession, starts: basis.install.starts + 1)
        let running = try XCTUnwrap(s.finishTrialSwap(trial.ticket, installed: nextInstall))
        XCTAssertNil(try s.stageTrial("stale", replacing: other, epoch: 0), "installed")
        XCTAssertTrue(s.mayCheckTrial(trial.ticket, running: running, authorized: basis.publication))
    }

    func testTrialRestorationRequiresExactRunningTicketAndAuthorizedPredecessor() throws {
        let s = Staging(), basis = trialBasis()
        let trial = try XCTUnwrap(s.stageTrial("trial", replacing: basis, epoch: 0))
        XCTAssertTrue(s.takeTrial(trial.token, ticket: trial.ticket, current: basis))
        XCTAssertNotNil(s.beginTrialSwap(trial.ticket, current: basis))
        s.cancelTrial(trial.ticket)
        let installed = InstallStamp(processSession: basis.install.processSession, starts: 2)
        let running = try XCTUnwrap(s.finishTrialSwap(trial.ticket, installed: installed))
        let newer = InstallStamp(processSession: installed.processSession, starts: 3)
        XCTAssertNil(try s.stageTrial("trial", replacing: basis, epoch: 0))
        XCTAssertFalse(s.mayCheckTrial(trial.ticket, running: running, authorized: basis.publication))
        XCTAssertNil(s.takeTrialRestoration(trial.ticket, running: nil, authorized: basis.publication))
        XCTAssertNil(s.takeTrialRestoration(trial.ticket, running: .testing(ticket: trial.ticket, stamp: newer),
                                            authorized: basis.publication))
        XCTAssertNil(s.takeTrialRestoration(trial.ticket, running: running, authorized: nil))
        let winner = SealedPolicy.PublicationRecord.ID(namespace: basis.publication.namespace, generation: 2, nonce: UUID())
        XCTAssertNil(s.takeTrialRestoration(trial.ticket, running: running, authorized: winner))
        XCTAssertEqual(s.takeTrialRestoration(trial.ticket, running: running, authorized: basis.publication), basis)
        XCTAssertNil(s.takeTrialRestoration(trial.ticket, running: running, authorized: basis.publication))
    }

    func testTrialExpiryAndOwnerClear() throws {
        let clock = Clock(), s = Staging(now: { clock.now }), basis = trialBasis()
        let expired = try XCTUnwrap(s.stageTrial("trial", replacing: basis, epoch: 0))
        clock.advance(Staging.lifetime)
        XCTAssertFalse(s.takeTrial(expired.token, ticket: expired.ticket, current: basis))

        let pending = try XCTUnwrap(s.stageTrial("trial", replacing: basis, epoch: 0))
        XCTAssertTrue(s.takeTrial(pending.token, ticket: pending.ticket, current: basis))
        clock.advance(Staging.lifetime)
        XCTAssertNil(s.beginTrialSwap(pending.ticket, current: basis))

        let cleared = try XCTUnwrap(s.stageTrial("trial", replacing: basis, epoch: 0))
        XCTAssertTrue(s.takeTrial(cleared.token, ticket: cleared.ticket, current: basis))
        s.clear(uid: basis.uid)
        XCTAssertNil(s.beginTrialSwap(cleared.ticket, current: basis))
        XCTAssertNil(try s.stageTrial("trial", replacing: basis, epoch: 0))

        let fresh = try XCTUnwrap(s.stageTrial("trial", replacing: basis, epoch: 1))
        XCTAssertTrue(s.takeTrial(fresh.token, ticket: fresh.ticket, current: basis))
        XCTAssertNotNil(s.beginTrialSwap(fresh.ticket, current: basis))
        let installed = InstallStamp(processSession: basis.install.processSession, starts: 2)
        let running = try XCTUnwrap(s.finishTrialSwap(fresh.ticket, installed: installed))
        XCTAssertNil(s.takeTrialRestoration(fresh.ticket, running: running, authorized: basis.publication))
        clock.advance(Staging.lifetime)
        XCTAssertFalse(s.mayCheckTrial(fresh.ticket, running: running, authorized: basis.publication))
        XCTAssertEqual(s.takeTrialRestoration(fresh.ticket, running: running, authorized: basis.publication), basis)
    }

    func testClearDuringTrialPreservesOnlyAuthorizedRestoration() throws {
        for clearBeforeFinish in [true, false] {
            let s = Staging(), basis = trialBasis()
            let trial = try XCTUnwrap(s.stageTrial("trial", replacing: basis, epoch: 0))
            XCTAssertTrue(s.takeTrial(trial.token, ticket: trial.ticket, current: basis))
            XCTAssertNotNil(s.beginTrialSwap(trial.ticket, current: basis))
            s.clear(uid: basis.uid + 1)
            if clearBeforeFinish { s.clear(uid: basis.uid) }
            let stamp = InstallStamp(processSession: basis.install.processSession, starts: 2)
            let run = try XCTUnwrap(s.finishTrialSwap(trial.ticket, installed: stamp))
            if !clearBeforeFinish {
                XCTAssertTrue(s.mayCheckTrial(trial.ticket, running: run, authorized: basis.publication))
                s.clear(uid: basis.uid)
            }

            XCTAssertFalse(s.mayCheckTrial(trial.ticket, running: run, authorized: basis.publication))
            XCTAssertNil(s.takeTrialRestoration(trial.ticket, running: run, authorized: nil))
            XCTAssertEqual(s.takeTrialRestoration(trial.ticket, running: run, authorized: basis.publication), basis)
            XCTAssertNil(s.takeTrialRestoration(trial.ticket, running: run, authorized: basis.publication))
        }
    }

    private static let fixtureOwnerUID: uid_t = 424242
    private static let fixtureOwnerGUID = "841E62B4-7B98-42B9-9BCF-1E025354CC06"

    private static func ownerRecord(
        nodes: [String] = ["/Local/Default"], uids: [String] = ["424242"],
        guids: [String] = [StagingTests.fixtureOwnerGUID]
    ) -> OwnerObserver.Record {
        OwnerObserver.Record(localNodes: nodes, uids: uids, generatedUIDs: guids)
    }

    func testRenewalOwnerObservationRequiresBothExactLocalIndices() throws {
        let good = Self.ownerRecord()
        let otherGUID = "930F8384-98EF-4130-A152-CA0853B52C82"
        let malformed = [
            Self.ownerRecord(nodes: []),
            Self.ownerRecord(nodes: ["/Search"]),
            Self.ownerRecord(nodes: ["/Local/Default", "/Local/Default"]),
            Self.ownerRecord(uids: ["424243"]),
            Self.ownerRecord(uids: ["0424242"]),
            Self.ownerRecord(uids: ["424242", "424242"]),
            Self.ownerRecord(guids: []),
            Self.ownerRecord(guids: ["broken"]),
            Self.ownerRecord(guids: ["00000000-0000-0000-0000-000000000000"]),
            Self.ownerRecord(guids: ["FFFFEEEE-DDDD-CCCC-BBBB-AAAA00000001"]),
            Self.ownerRecord(guids: ["AAAABBBB-CCCC-DDDD-EEEE-FFFF00000001"]),
            Self.ownerRecord(guids: [Self.fixtureOwnerGUID, otherGUID]),
        ]
        let calls = Mutex<[OwnerObserver.Match]>([])
        let owner = OwnerObserver.observe(uid: Self.fixtureOwnerUID, stillCurrent: { true }) { match, _ in
            calls.withLock { $0.append(match) }
            return [good]
        }
        XCTAssertEqual(owner, RenewalLedger.Owner(
            uid: Self.fixtureOwnerUID, incarnation: try XCTUnwrap(UUID(uuidString: Self.fixtureOwnerGUID))
        ))
        XCTAssertEqual(calls.withLock { $0 }, [.uid("424242"), .generatedUID(Self.fixtureOwnerGUID)])

        for invalid in [[] as [OwnerObserver.Record], [good, good]] + malformed.map({ [$0] }) {
            for failForward in [true, false] {
                calls.withLock { $0 = [] }
                XCTAssertNil(OwnerObserver.observe(uid: Self.fixtureOwnerUID, stillCurrent: { true }) { match, _ in
                    calls.withLock { $0.append(match) }
                    switch match {
                    case .uid: return failForward ? invalid : [good]
                    case .generatedUID: return failForward ? [good] : invalid
                    }
                })
                XCTAssertEqual(calls.withLock { $0.count }, failForward ? 1 : 2)
            }
        }
        let replaced = Self.ownerRecord(guids: [otherGUID])
        XCTAssertNil(OwnerObserver.observe(uid: Self.fixtureOwnerUID, stillCurrent: { true }) { match, _ in
            switch match {
            case .uid: [good]
            case .generatedUID: [replaced]
            }
        })
    }

    func testRenewalOwnerObservationStopsAtInvalidationOrLookupFailure() {
        enum DirectoryError: Error { case unreadable }
        let good = Self.ownerRecord()
        for cut in 0...2 {
            let count = Mutex(0)
            XCTAssertNil(OwnerObserver.observe(
                uid: Self.fixtureOwnerUID, stillCurrent: { count.withLock { $0 < cut } }
            ) { _, _ in
                count.withLock { $0 += 1 }
                return [good]
            })
            XCTAssertEqual(count.withLock { $0 }, cut)
        }
        for failure in 1...2 {
            let count = Mutex(0)
            XCTAssertNil(OwnerObserver.observe(uid: Self.fixtureOwnerUID, stillCurrent: { true }) { _, _ in
                let call = count.withLock { $0 += 1; return $0 }
                if call == failure { throw DirectoryError.unreadable }
                return [good]
            })
            XCTAssertEqual(count.withLock { $0 }, failure)
        }
    }

    func testRenewalOwnerObserverRefusesContentionAndDiscardsLateCancelledResult() {
        let entered = expectation(description: "forward query blocked")
        let finished = expectation(description: "superseded query settled")
        let release = DispatchSemaphore(value: 0)
        let good = Self.ownerRecord()
        let current = Mutex(true)
        let count = Mutex(0)
        let observer = OwnerObserver { _, _ in
            let call = count.withLock { $0 += 1; return $0 }
            if call == 1 {
                entered.fulfill()
                _ = release.wait(timeout: .now() + .seconds(5))
            }
            return [good]
        }
        defer { release.signal() }
        let deadline = DispatchTime.now() + .seconds(5)
        XCTAssertTrue(observer.start(
            uid: Self.fixtureOwnerUID, deadline: deadline, stillCurrent: { current.withLock { $0 } }
        ) { result in
            XCTAssertNil(result)
            finished.fulfill()
        })
        wait(for: [entered], timeout: 2)
        XCTAssertFalse(observer.start(uid: Self.fixtureOwnerUID, deadline: deadline, stillCurrent: { true }) { _ in
            XCTFail("Busy request produced a reply")
        })
        current.withLock { $0 = false }
        release.signal()
        wait(for: [finished], timeout: 2)
        XCTAssertEqual(count.withLock { $0 }, 1)
    }

    func testRenewalOwnerObserverDeliversExactOwnerAsynchronously() throws {
        let good = Self.ownerRecord()
        let expected = RenewalLedger.Owner(
            uid: Self.fixtureOwnerUID, incarnation: try XCTUnwrap(UUID(uuidString: Self.fixtureOwnerGUID))
        )
        let calls = Mutex<[OwnerObserver.Match]>([])
        let finished = expectation(description: "exact result")
        let observer = OwnerObserver { match, _ in
            XCTAssertFalse(Thread.isMainThread)
            calls.withLock { $0.append(match) }
            return [good]
        }
        XCTAssertTrue(observer.start(
            uid: Self.fixtureOwnerUID, deadline: .now() + .seconds(5), stillCurrent: { true }
        ) { result in
            XCTAssertEqual(result, expected)
            finished.fulfill()
        })
        wait(for: [finished], timeout: 5)
        XCTAssertEqual(calls.withLock { $0 }, [.uid("424242"), .generatedUID(Self.fixtureOwnerGUID)])
    }

    func testRenewalOwnerObserverDeadlineCompletesWhileLookupIsOutstanding() throws {
        let entered = expectation(description: "directory lookup started")
        let expired = expectation(description: "deadline replied without directory")
        let drained = expectation(description: "late directory work returned")
        let fresh = expectation(description: "new request completed")
        let release = DispatchSemaphore(value: 0)
        let calls = Mutex<[OwnerObserver.Match]>([])
        let expiredReplies = Mutex(0)
        let good = Self.ownerRecord()
        let expected = RenewalLedger.Owner(
            uid: Self.fixtureOwnerUID, incarnation: try XCTUnwrap(UUID(uuidString: Self.fixtureOwnerGUID))
        )
        let queue = DispatchQueue(label: "renewal-owner-test")
        let observer = OwnerObserver(queue: queue) { match, _ in
            let call = calls.withLock { $0.append(match); return $0.count }
            if call == 1 {
                entered.fulfill()
                _ = release.wait(timeout: .now() + .seconds(15))
            }
            return [good]
        }
        defer { release.signal() }
        XCTAssertTrue(observer.start(
            uid: Self.fixtureOwnerUID, deadline: .now() + .seconds(3), stillCurrent: { true }
        ) { result in
            let reply = expiredReplies.withLock { $0 += 1; return $0 }
            XCTAssertEqual(reply, 1)
            XCTAssertNil(result)
            if reply == 1 { expired.fulfill() }
        })
        wait(for: [entered, expired], timeout: 8, enforceOrder: true)
        XCTAssertFalse(observer.start(
            uid: Self.fixtureOwnerUID, deadline: .now() + .seconds(5), stillCurrent: { true }
        ) { _ in
            XCTFail("Expired lookup still owns the worker slot")
        })
        queue.async { drained.fulfill() }
        release.signal()
        wait(for: [drained], timeout: 5)
        XCTAssertEqual(expiredReplies.withLock { $0 }, 1)
        XCTAssertEqual(calls.withLock { $0 }, [.uid("424242")])

        XCTAssertTrue(observer.start(
            uid: Self.fixtureOwnerUID, deadline: .now() + .seconds(5), stillCurrent: { true }
        ) { result in
            XCTAssertEqual(result, expected)
            fresh.fulfill()
        })
        wait(for: [fresh], timeout: 5)
        XCTAssertEqual(expiredReplies.withLock { $0 }, 1)
        XCTAssertEqual(calls.withLock { $0 }, [
            .uid("424242"), .uid("424242"), .generatedUID(Self.fixtureOwnerGUID),
        ])
    }

    private final class CompatibilityEndpoint: NSObject, NSXPCListenerDelegate, RenewalCompatibilityXPC, @unchecked Sendable {
        typealias Reply = @Sendable (String?, Int) -> Void
        let respond: @Sendable (String, Int, @escaping Reply) -> Void

        init(respond: @escaping @Sendable (String, Int, @escaping Reply) -> Void) {
            self.respond = respond
        }

        func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
            connection.exportedInterface = NSXPCInterface(with: RenewalCompatibilityXPC.self)
            connection.exportedObject = self
            connection.resume()
            return true
        }

        func renewalCompatibility(_ nonce: String, version: Int, reply: @escaping (String?, Int) -> Void) {
            nonisolated(unsafe) let reply = reply
            respond(nonce, version) { reply($0, $1) }
        }
    }

    private func withCompatibilityEndpoint(
        _ respond: @escaping @Sendable (String, Int, @escaping CompatibilityEndpoint.Reply) -> Void,
        run: (NSXPCConnection) throws -> Void
    ) rethrows {
        let endpoint = CompatibilityEndpoint(respond: respond)
        let listener = NSXPCListener.anonymous()
        listener.delegate = endpoint
        listener.resume()
        defer { listener.invalidate() }
        let connection = NSXPCConnection(listenerEndpoint: listener.endpoint)
        connection.remoteObjectInterface = NSXPCInterface(with: CommandXPCProtocol.self)
        try withExtendedLifetime(endpoint) { try run(connection) }
    }

    func testRenewalCompatibilityOverAnonymousXPC() throws {
        let nonce = UUID()
        let version = RenewalCompatibility.version
        for (request, requestedVersion, open, compatible) in [
            (nonce.uuidString, version, true, true),
            (nonce.uuidString, 0, true, false),
            (nonce.uuidString, Int.max, true, false),
            (nonce.uuidString, version, false, false),
            (nonce.uuidString + "0", version, true, false),
            (nonce.uuidString.replacingOccurrences(of: "-", with: "x"), version, true, false),
        ] {
            try withCompatibilityEndpoint({ nonce, version, reply in
                let response = RenewalCompatibility.response(to: nonce, version: version, sessionOpen: open)
                reply(response.0, response.1)
            }) { connection in
                let answered = expectation(description: "compatibility reply for version \(requestedVersion)")
                connection.resume()
                defer { connection.invalidate() }
                let proxy = try XCTUnwrap(connection.remoteObjectProxyWithErrorHandler { error in
                    XCTFail("Anonymous XPC request failed: \(error)")
                    answered.fulfill()
                } as? CommandXPCProtocol)
                proxy.renewalCompatibility(request, version: requestedVersion) { echo, reportedVersion in
                    XCTAssertEqual(RenewalCompatibility.matches(echo, version: reportedVersion, nonce: nonce), compatible)
                    XCTAssertEqual(echo, compatible ? request : nil)
                    XCTAssertEqual(reportedVersion, compatible ? version : 0)
                    answered.fulfill()
                }
                wait(for: [answered], timeout: 3)
            }
        }
    }

    func testRenewalCompatibilityRejectsStaleReply() throws {
        let nonce = UUID(), previous = UUID()
        let version = RenewalCompatibility.version
        for (echo, reportedVersion) in [(previous.uuidString, version), (nonce.uuidString, version + 1)] {
            try withCompatibilityEndpoint({ _, _, reply in reply(echo, reportedVersion) }) { connection in
                let answered = expectation(description: "invalid compatibility reply")
                connection.resume()
                defer { connection.invalidate() }
                let proxy = try XCTUnwrap(connection.remoteObjectProxyWithErrorHandler { error in
                    XCTFail("Anonymous XPC request failed: \(error)")
                    answered.fulfill()
                } as? CommandXPCProtocol)
                proxy.renewalCompatibility(nonce.uuidString, version: version) { actualEcho, actualVersion in
                    XCTAssertEqual(actualEcho, echo)
                    XCTAssertEqual(actualVersion, reportedVersion)
                    XCTAssertFalse(RenewalCompatibility.matches(actualEcho, version: actualVersion, nonce: nonce))
                    answered.fulfill()
                }
                wait(for: [answered], timeout: 3)
            }
        }
    }

    func testRenewalCompatibilityInvalidationRejectsLateReply() throws {
        let nonce = UUID()
        let version = RenewalCompatibility.version
        let arrived = expectation(description: "request reached the server")
        let invalidated = expectation(description: "client invalidated")
        let answered = expectation(description: "reply delivered after invalidation")
        answered.isInverted = true
        let pending = Mutex<CompatibilityEndpoint.Reply?>(nil)
        try withCompatibilityEndpoint({ _, _, reply in
            pending.withLock { $0 = reply }
            arrived.fulfill()
        }) { connection in
            connection.invalidationHandler = { invalidated.fulfill() }
            connection.resume()
            defer { connection.invalidate() }
            let proxy = try XCTUnwrap(connection.remoteObjectProxyWithErrorHandler { _ in } as? CommandXPCProtocol)
            proxy.renewalCompatibility(nonce.uuidString, version: version) { _, _ in answered.fulfill() }
            wait(for: [arrived], timeout: 3)
            let send = try XCTUnwrap(pending.withLock { $0 })
            connection.invalidate()
            wait(for: [invalidated], timeout: 3)
            send(nonce.uuidString, version)
            wait(for: [answered], timeout: 0.2)
        }
    }

    private final class Clock: Sendable {
        let base = ContinuousClock.now
        let offset = Mutex(Duration.zero)
        var now: ContinuousClock.Instant { base + offset.withLock { $0 } }
        func advance(_ d: Duration) { offset.withLock { $0 += d } }
    }

    /// Rules that let a browser out bring the ones that end it, and run only while the app that asked is there.
    func testRulesWithABrowserOutRunOnlyWhileItLasts() throws {
        let s = Staging()
        let staged = try s.stage("out", persist: false, back: "in", uid: 501, epoch: s.epoch(for: 501))
        let entry = try XCTUnwrap(s.take(staged.token))
        XCTAssertEqual(entry.back, "in")
        XCTAssertNil(s.take(try s.stage("any", persist: true, uid: 501, epoch: s.epoch(for: 501)).token)?.back)

        var hold = LetOut.Hold()
        let first = UUID(), second = UUID()
        XCTAssertFalse(hold.allows(entry.back, uid: 501), "Nobody asked")
        XCTAssertTrue(hold.allows(nil, uid: 501), "Every other change runs as before")
        XCTAssertTrue(hold.begin(first, uid: 501))
        XCTAssertTrue(hold.allows(entry.back, uid: 501))
        XCTAssertFalse(hold.allows(entry.back, uid: 502), "Another user's")
        hold.runs(entry.back)
        // The app quits: what runs goes back, and a change it still had on its way comes too late.
        XCTAssertFalse(hold.end(second), "An older connection's end")
        XCTAssertTrue(hold.end(first))
        XCTAssertEqual(hold.back, "in")
        XCTAssertFalse(hold.allows(entry.back, uid: 501))
        XCTAssertFalse(hold.end(first), "Once")
        XCTAssertFalse(hold.begin(second, uid: 501), "The first browser is still out")
        hold.runs(nil)
        // A pause, a block of everything or the browser back on its route ran since: nothing is put in its place.
        XCTAssertTrue(hold.begin(second, uid: 501))
        XCTAssertFalse(hold.begin(first, uid: 501), "One at a time")
        hold.runs("in")
        hold.runs(nil)
        XCTAssertTrue(hold.end(second))
        XCTAssertNil(hold.back)
    }

    func testATokenWorksOnceAndOnlyForItsConfig() throws {
        let s = Staging()
        let a = try s.stage("A", persist: true, uid: 501, epoch: s.epoch(for: 501))
        let b = try s.stage("B", persist: false, uid: 502, epoch: s.epoch(for: 502))
        XCTAssertNotEqual(a.token, b.token)
        XCTAssertEqual(a.token.count, 64)
        XCTAssertFalse(a.token.contains(a.revision))
        let e = try XCTUnwrap(s.take(b.token))
        XCTAssertEqual(e.config, "B")
        XCTAssertFalse(e.persist)
        XCTAssertEqual(e.uid, 502)
        XCTAssertEqual(e.revision, Staging.revision("B"))
        XCTAssertNil(s.take(b.token), "replayed")
        XCTAssertEqual(s.take(a.token)?.config, "A")
        XCTAssertNil(s.take(""))
        XCTAssertNil(s.take("not a token"))
    }

    func testTheSameConfigStagedTwiceGetsTwoTokensAndOneRevision() throws {
        let s = Staging()
        let a = try s.stage("A", persist: true, uid: 501, epoch: s.epoch(for: 501)), b = try s.stage("A", persist: true, uid: 501, epoch: s.epoch(for: 501))
        XCTAssertNotEqual(a.token, b.token)
        XCTAssertEqual(a.revision, b.revision)
        XCTAssertNotEqual(a.revision, Staging.revision("B"))
    }

    func testATokenExpires() throws {
        let clock = Clock()
        let s = Staging(now: { clock.now })
        let a = try s.stage("A", persist: true, uid: 501, epoch: s.epoch(for: 501))
        let b = try s.stage("B", persist: true, uid: 501, epoch: s.epoch(for: 501))
        clock.advance(Staging.lifetime - .seconds(1))
        XCTAssertNotNil(s.take(a.token))
        clock.advance(.seconds(1))
        XCTAssertNil(s.take(b.token), "expired")
    }

    func testOnlyAFewWaitAndTheOldestMakesRoom() throws {
        let clock = Clock()
        let s = Staging(now: { clock.now })
        var tokens: [String] = []
        for i in 0...Staging.capacity {
            tokens.append(try s.stage("\(i)", persist: false, uid: 501, epoch: s.epoch(for: 501)).token)
            clock.advance(.milliseconds(1))
        }
        XCTAssertNil(s.take(tokens[0]), "evicted")
        for t in tokens.dropFirst() { XCTAssertNotNil(s.take(t)) }
    }

    func testClearDropsEverythingAUserHasPendingAndWhatIsBeingChecked() throws {
        let s = Staging()
        let a = try s.stage("A", persist: true, uid: 501, epoch: s.epoch(for: 501))
        let other = try s.stage("B", persist: true, uid: 502, epoch: s.epoch(for: 502))
        // A check that began before the reset finishes after it: nothing it staged may survive the reset.
        let before = s.epoch(for: 501), otherBefore = s.epoch(for: 502)
        s.clear(uid: 501)
        XCTAssertNil(s.take(a.token))
        XCTAssertThrowsError(try s.stage("B", persist: true, uid: 501, epoch: before))
        XCTAssertNoThrow(try s.stage("B", persist: true, uid: 501, epoch: s.epoch(for: 501)))
        // Another user's sign-out or reset leaves this user's pending changes, and their checks under way, alone.
        XCTAssertEqual(s.epoch(for: 502), otherBefore)
        XCTAssertNoThrow(try s.stage("C", persist: true, uid: 502, epoch: otherBefore))
        XCTAssertEqual(s.take(other.token)?.config, "B")
    }

    func testAUserCanPushOutOnlyTheirOwnPendingChanges() throws {
        let clock = Clock()
        let s = Staging(now: { clock.now })
        let a = try s.stage("A", persist: true, uid: 501, epoch: s.epoch(for: 501))
        clock.advance(.milliseconds(1))
        var resets: [String] = []
        for _ in 0...Staging.capacity {
            _ = try s.stage("B", persist: true, uid: 502, epoch: s.epoch(for: 502))
            resets.append(try s.stage("", persist: false, uid: 502, epoch: s.epoch(for: 502), for: .reset).token)
            clock.advance(.milliseconds(1))
        }
        XCTAssertEqual(s.take(a.token)?.config, "A", "another user's many stages and resets don't evict it")
        XCTAssertNil(s.take(resets[0], for: .reset), "their own oldest went")
        // A user's resets and runs make room separately: a burst of resets leaves their own pending start.
        let run = try s.stage("A", persist: true, uid: 501, epoch: s.epoch(for: 501))
        for _ in 0...Staging.capacity { _ = try s.stage("", persist: false, uid: 501, epoch: s.epoch(for: 501), for: .reset) }
        XCTAssertNotNil(s.take(run.token))
    }

    func testWhatRunsDecidesTheAcknowledgement() {
        let r = Staging.revision("A"), old = Staging.revision("old")
        // Persisted: durable only once the sealed copy is this one.
        XCTAssertEqual(EngineAck.outcome(running: r, durable: r, revision: r, persist: true), .runs(durable: true))
        XCTAssertEqual(EngineAck.outcome(running: r, durable: nil, revision: r, persist: true), .runs(durable: false))
        XCTAssertEqual(EngineAck.outcome(running: r, durable: old, revision: r, persist: true), .runs(durable: false))
        // A pause isn't sealed: on-demand needs some sealed copy to start, never this one.
        XCTAssertEqual(EngineAck.outcome(running: r, durable: old, revision: r, persist: false), .runs(durable: true))
        XCTAssertEqual(EngineAck.outcome(running: r, durable: nil, revision: r, persist: false), .runs(durable: false))
        // Connected with something else (the sealed copy, after the token expired), or nothing at all.
        XCTAssertEqual(EngineAck.outcome(running: old, durable: old, revision: r, persist: true), .other)
        XCTAssertEqual(EngineAck.outcome(running: nil, durable: r, revision: r, persist: true), .other)
    }

    func testConcurrentStartsUseOneTokenOnce() throws {
        let s = Staging()
        let a = try s.stage("A", persist: true, uid: 501, epoch: s.epoch(for: 501))
        let wins = Mutex(0)
        DispatchQueue.concurrentPerform(iterations: 64) { _ in
            if s.take(a.token) != nil { wins.withLock { $0 += 1 } }
        }
        XCTAssertEqual(wins.withLock { $0 }, 1)
    }

    func testStartOptionsCanOnlyNameAToken() {
        XCTAssertNil(Staging.token(in: nil))
        XCTAssertNil(Staging.token(in: [:]))
        // The old way in: a configuration in the options themselves. Ignored, persist flag and all.
        XCTAssertNil(Staging.token(in: ["config": "{}", "persist": NSNumber(value: true)]))
        XCTAssertNil(Staging.token(in: ["token": NSNumber(value: 1)]))
        XCTAssertEqual(Staging.token(in: ["token": "abc", "config": "{}"]), "abc")
    }

    func testAResetTokenIsGoodForAResetOnly() throws {
        let s = Staging()
        let reset = try s.stage("", persist: false, uid: 501, epoch: s.epoch(for: 501), for: .reset)
        XCTAssertNil(s.take(reset.token), "a reset token can't start or reload anything")
        let reset2 = try s.stage("", persist: false, uid: 501, epoch: s.epoch(for: 501), for: .reset)
        XCTAssertEqual(s.take(reset2.token, for: .reset)?.uid, 501)
        let run = try s.stage("A", persist: true, uid: 501, epoch: s.epoch(for: 501))
        XCTAssertNil(s.take(run.token, for: .reset), "a configuration's token can't reset")
        XCTAssertNil(s.take(run.token), "and is gone once tried")
    }

    func testEachUserSeesAndChangesOnlyTheEngineTheyStarted() {
        // Nothing runs: anyone may start. Running: only its owner stages, watches or changes it.
        XCTAssertTrue(Ownership.mayStage(502, running: nil))
        XCTAssertTrue(Ownership.mayStage(501, running: 501))
        XCTAssertFalse(Ownership.mayStage(502, running: 501))
        XCTAssertTrue(Ownership.mayUse(501, running: 501))
        XCTAssertFalse(Ownership.mayUse(502, running: 501))
        XCTAssertFalse(Ownership.mayUse(501, running: nil))
    }

    func testAResetStopsOnlyTheirOwnEngine() {
        // Another user's engine runs: their engine and identity stay; only the asker's own identity goes. The sealed copy
        // gets what a sign-out would do to it either way (see the sign-out test), so a Tailscale key can't outlive it.
        XCTAssertEqual(Ownership.reset(502, running: 501), .ownIdentity)
        XCTAssertEqual(Ownership.reset(501, running: 501), .everything)
        XCTAssertEqual(Ownership.reset(502, running: nil), .everything)
    }

    func testUnusedIdentityResetRequiresCurrentOwnerAndSafeConfigurations() throws {
        let vpn = try ConfigVet.check(Fixture.text("golden/openvpn.json"))
        let tailnet = try ConfigVet.check(Fixture.text("golden/headscale.json"))
        let safe = try XCTUnwrap(SealedPolicy.encode(vpn, owner: 501))
        let unsafe = try XCTUnwrap(SealedPolicy.encode(tailnet, owner: 501))
        func allowed(owner: uid_t? = 501, engine: Int? = 4, epoch: Int = 2, _ current: String?, _ seal: Data?) -> Bool {
            Ownership.mayResetUnusedIdentity(501, running: owner, engine: (4, engine), epoch: (2, epoch),
                                             current: current, sealed: { seal })
        }
        XCTAssertTrue(allowed(vpn, safe))
        XCTAssertTrue(allowed(vpn, nil))
        XCTAssertFalse(allowed(owner: 502, vpn, safe))
        XCTAssertFalse(allowed(owner: nil, vpn, safe))
        XCTAssertFalse(allowed(engine: nil, vpn, safe), "a failed reload can leave the last configuration in memory")
        XCTAssertFalse(allowed(engine: 5, vpn, safe))
        XCTAssertFalse(allowed(epoch: 3, vpn, safe))
        XCTAssertFalse(allowed(nil, safe))
        XCTAssertFalse(allowed("{}", safe))
        XCTAssertFalse(allowed(tailnet, safe))
        XCTAssertFalse(allowed(vpn, unsafe))
        XCTAssertFalse(allowed(vpn, Data()))
        XCTAssertFalse(allowed(vpn, try XCTUnwrap(SealedPolicy.encode("{}", owner: 501))))
        XCTAssertFalse(allowed(vpn, try XCTUnwrap(SealedPolicy.encode(vpn, owner: 502))))
        XCTAssertFalse(Ownership.mayResetUnusedIdentity(501, running: 501, engine: (4, 4), epoch: (2, 2),
                                                        current: vpn, sealed: { throw Fail("Key unavailable") }))
    }

    func testUnattendedStartRunsOnlyACopyThisBuildSealed() throws {
        let current = try XCTUnwrap(SealedPolicy.encode("{}", owner: 501))
        XCTAssertTrue(SealedPolicy.accepts(current, appStarted: false))
        // A copy an older build sealed: no marker, or an older one. Refused unattended, never when the app started it.
        let old = Data(#"{"config":"{}","owner":501}"#.utf8)
        let older = Data(#"{"config":"{}","owner":501,"format":1}"#.utf8)
        for data in [old, older] {
            XCTAssertFalse(SealedPolicy.accepts(data, appStarted: false))
            XCTAssertTrue(SealedPolicy.accepts(data, appStarted: true))
            XCTAssertNotNil(SealedPolicy.decode(data), "other readers still see who it belongs to")
        }
        XCTAssertFalse(SealedPolicy.accepts(Data(#"{"config":"{}","owner":501,"format":"2"}"#.utf8), appStarted: false))
        XCTAssertFalse(SealedPolicy.accepts(Data("nonsense".utf8), appStarted: false))
        XCTAssertEqual(try XCTUnwrap(SealedPolicy.decode(current)).owner, 501)
    }

    func testTheSealedCopyCarriesItsOwnerAndAnOlderOneHasNone() throws {
        let config = try XCTUnwrap(Fixture.text("golden/example.json").nilIfEmpty)
        let sealed = try XCTUnwrap(SealedPolicy.encode(config, owner: 501))
        let back = try XCTUnwrap(SealedPolicy.decode(sealed))
        XCTAssertEqual(back.config, config)
        XCTAssertEqual(back.owner, 501)
        // What older versions sealed: the bare configuration. Nobody's, so nobody's to start.
        XCTAssertNil(SealedPolicy.decode(Data(config.utf8)))
        for bad in [#"{"config":"{}"}"#, #"{"config":"{}","owner":true}"#, #"{"config":"{}","owner":-1}"#, #"{"config":1,"owner":501}"#, "[]", "x"] {
            XCTAssertNil(SealedPolicy.decode(Data(bad.utf8)), bad)
        }
    }

    func testCorruptPublicationCannotRunAsLegacy() throws {
        let legacy = try XCTUnwrap(SealedPolicy.encode("{}", owner: 501))
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: legacy) as? [String: Any])
        let malformed: [Any] = [NSNull(), false, "unknown", [:], ["version": 2, "withdrawn": UUID().uuidString]]
        for value in malformed {
            object["publication"] = value
            let data = try JSONSerialization.data(withJSONObject: object)
            XCTAssertFalse(SealedPolicy.accepts(data, appStarted: false))
            XCTAssertNil(SealedPolicy.decode(data))
        }
    }

    func testForeignPublicationCannotRunAsLegacy() throws {
        let seal = try XCTUnwrap(SealedPolicy.encode("{}", owner: 501, search: "example.test", setup: "stamp"))
        let published = try XCTUnwrap(SealedPolicy.encodePublished(seal, record: publicationRecord()))
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: published) as? [String: Any])
        let changes: [String: Any] = ["owner": 502, "config": #"{"outbounds":[]}"#, "search": "", "setup": "other", "fallback": true]
        for (field, value) in changes {
            var foreign = object
            foreign[field] = value
            let data = try JSONSerialization.data(withJSONObject: foreign)
            XCTAssertFalse(SealedPolicy.accepts(data, appStarted: false), field)
            XCTAssertNil(SealedPolicy.decode(data), field)
            XCTAssertNil(SealedPolicy.withdrawPublication(data), field)
        }
    }

    func testCorruptPublicationFieldsCannotBecomeLegacy() throws {
        let seal = try XCTUnwrap(SealedPolicy.encode("{}", owner: 501, search: "example.test", setup: "stamp"))
        let published = try XCTUnwrap(SealedPolicy.encodePublished(seal, record: publicationRecord()))
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: published) as? [String: Any])
        let record = try XCTUnwrap(object["publication"] as? [String: Any])
        let changes: [String: Any] = ["version": 2, "appRecordDigest": "", "predecessor": try XCTUnwrap(record["id"])]
        for (field, value) in changes {
            var corrupt = record
            corrupt[field] = value
            object["publication"] = corrupt
            let data = try JSONSerialization.data(withJSONObject: object)
            XCTAssertNil(SealedPolicy.decodeWithPublication(data), field)
            XCTAssertFalse(SealedPolicy.accepts(data, appStarted: false), field)
            XCTAssertNil(SealedPolicy.withdrawPublication(data), field)
        }
    }

    func testPublicationRecordAndWithdrawal() throws {
        let seal = try XCTUnwrap(SealedPolicy.encode("{}", owner: 501, search: "example.test", setup: "stamp"))
        XCTAssertEqual(SealedPolicy.decodeWithPublication(seal)?.publication, .legacy)
        let record = publicationRecord()
        let published = try XCTUnwrap(SealedPolicy.encodePublished(seal, record: record))
        XCTAssertEqual(SealedPolicy.decodeWithPublication(published)?.publication, .published(record))
        XCTAssertFalse(SealedPolicy.accepts(published, appStarted: false))

        let withdrawn = try XCTUnwrap(SealedPolicy.withdrawPublication(published))
        guard case .withdrawn(let namespace)? = SealedPolicy.decodeWithPublication(withdrawn)?.publication else {
            return XCTFail("Expected explicit withdrawal")
        }
        XCTAssertNotEqual(namespace, record.id.namespace)
        XCTAssertTrue(SealedPolicy.accepts(withdrawn, appStarted: false))
        let withdrawnAgain = try XCTUnwrap(SealedPolicy.withdrawPublication(withdrawn))
        guard case .withdrawn(let nextNamespace)? = SealedPolicy.decodeWithPublication(withdrawnAgain)?.publication else {
            return XCTFail("Expected explicit withdrawal")
        }
        XCTAssertNotEqual(namespace, nextNamespace)
        var fields = try XCTUnwrap(JSONSerialization.jsonObject(with: withdrawn) as? [String: Any])
        fields.removeValue(forKey: "publication")
        XCTAssertEqual(try JSONSerialization.data(withJSONObject: fields, options: [.sortedKeys]), seal)
    }

    func testLegacySealHasNoPublicationAndKeepsItsBytes() throws {
        let expected = Data(#"{"config":"{}","format":2,"owner":501,"search":"example.test","setup":"stamp"}"#.utf8)
        XCTAssertEqual(SealedPolicy.encode("{}", owner: 501, search: "example.test", setup: "stamp"), expected)
        XCTAssertTrue(SealedPolicy.accepts(expected, appStarted: false))
        let read = try XCTUnwrap(SealedPolicy.decode(expected))
        XCTAssertEqual(read.config, "{}")
        XCTAssertEqual(read.owner, 501)
        XCTAssertEqual(read.search, "example.test")
        XCTAssertFalse(read.fallback)
    }

    private func publicationRecord() -> SealedPolicy.PublicationRecord {
        SealedPolicy.PublicationRecord(
            id: .init(namespace: UUID(), generation: 1, nonce: UUID()), predecessor: nil,
            owner: 501, storeID: UUID(), setupRevision: 7, accountIncarnation: UUID(), setupStamp: "stamp",
            profile: "Work", appRecordDigest: Data(repeating: 1, count: 32),
            configRevision: Staging.revision("{}", search: "example.test"), search: "example.test",
            manifestDigest: Data(repeating: 2, count: 32)
        )
    }

    func testASignOutDropsOnlyAUsersOwnSealedCopy() {
        XCTAssertEqual(Ownership.forget(501, seal: .owner(501)), .drop)
        XCTAssertNil(Ownership.forget(502, seal: .owner(501)), "another user's: theirs to keep")
        XCTAssertEqual(Ownership.forget(502, seal: .none), .keep)
        // Nothing anyone can start: dropped (it may hold the account).
        XCTAssertEqual(Ownership.forget(502, seal: .legacy), .drop)
        // Whose it is can't be told now: never deleted, only never started as the signed-out user's.
        XCTAssertEqual(Ownership.forget(502, seal: .unreadable), .suppress)
    }

    /// A drop named for one sealing never drops a copy sealed since (it came, or ran, late), also one with the same content.
    func testALateDropNeverDropsANewerCopy() {
        let a = UUID().uuidString, b = UUID().uuidString
        XCTAssertTrue(Ownership.forgetStands(expected: a, current: a))
        XCTAssertFalse(Ownership.forgetStands(expected: a, current: b))
        XCTAssertFalse(Ownership.forgetStands(expected: "none", current: b), "sealed after a drop asked for while there was none")
        XCTAssertFalse(Ownership.forgetStands(expected: "unknown", current: b))
        // Nothing there that could be theirs: whatever is left is dropped or set aside as before.
        XCTAssertTrue(Ownership.forgetStands(expected: a, current: nil))
        XCTAssertTrue(Ownership.forgetStands(expected: "none", current: nil))
        // An id that can't be read fences nothing: a signed-out account's copy never stays for want of it.
        let unreadable = Ownership.sealing(501, seal: .owner(501), id: nil, unreadable: true)
        XCTAssertEqual(unreadable, Ownership.unreadableSealing)
        for expected in [a, "none", "unknown", Ownership.unreadableSealing] {
            XCTAssertTrue(Ownership.forgetStands(expected: expected, current: unreadable))
        }
        // Unreadable (or missing) when asked, readable now: no proof of a sealing since.
        for expected in [Ownership.unreadableSealing, "", "junk"] { XCTAssertTrue(Ownership.forgetStands(expected: expected, current: b)) }
        // A known id that turned missing, empty or malformed: no proof either.
        for current in ["unknown", "", "junk"] { XCTAssertTrue(Ownership.forgetStands(expected: a, current: current)) }
    }

    /// "ok" only once the drop went through; a drop that could only be set aside stays owed, and asked for again.
    func testADropThatOnlySetTheCopyAsideIsStillOwed() {
        XCTAssertEqual(Ownership.forgetResult(step: .drop, applied: true, suppressed: false), "ok")
        XCTAssertEqual(Ownership.forgetResult(step: .drop, applied: false, suppressed: true), "suppressed")
        XCTAssertEqual(Ownership.forgetResult(step: .drop, applied: false, suppressed: false), "failed")
        // An ownerless copy an older version sealed is dropped too, and owed the same way until it is.
        XCTAssertEqual(Ownership.forget(501, seal: .legacy), .drop)
        // A copy whose drop failed still goes once it can't be read (no downgrade to setting it aside); another user's
        // newer copy (a sealing clears the pending drop) is never touched.
        XCTAssertEqual(Ownership.forget(501, seal: .unreadable, dropPending: true), .drop)
        XCTAssertEqual(Ownership.forget(501, seal: .unreadable, dropPending: false), .suppress)
        XCTAssertNil(Ownership.forget(501, seal: .owner(502), dropPending: true))
        // Nothing there, or one that can't be read now set aside by design: done.
        XCTAssertEqual(Ownership.forgetResult(step: .keep, applied: true, suppressed: false), "ok")
        XCTAssertEqual(Ownership.forgetResult(step: .suppress, applied: true, suppressed: false), "ok")
        XCTAssertEqual(Ownership.forgetResult(step: .suppress, applied: false, suppressed: false), "failed")
    }

    /// The sealing's id is told only for a copy that may be this user's: theirs, ownerless, or unreadable now.
    func testASealingIsNamedOnlyForACopyThatMayBeTheirs() {
        XCTAssertEqual(Ownership.sealing(501, seal: .owner(501), id: "x"), "x")
        XCTAssertEqual(Ownership.sealing(501, seal: .unreadable, id: "x"), "x")
        XCTAssertEqual(Ownership.sealing(501, seal: .legacy, id: nil), "unknown")
        XCTAssertNil(Ownership.sealing(501, seal: .owner(502), id: "x"))
        XCTAssertNil(Ownership.sealing(501, seal: .none, id: "x"))
        XCTAssertNil(Ownership.sealing(501, seal: .owner(502), id: nil, unreadable: true), "another user's: nothing told")
    }

    func testEachUserIsToldOnlyAboutTheirOwnEngineAndSealedCopy() {
        let a = Staging.revision("A"), b = Staging.revision("B")
        // Their own engine and sealed copy: both revisions.
        XCTAssertEqual(Ownership.revisions(501, running: (a, 501), sealed: (a, 501)), ["running": a, "durable": a, "startable": "1"])
        // Another user's engine runs over this user's sealed copy: theirs stays hidden, this user's copy is told.
        XCTAssertEqual(Ownership.revisions(501, running: (b, 502), sealed: (a, 501)), ["durable": a, "foreign": "1", "startable": "1"])
        // Another user's sealed copy is no reason to turn Connect on Demand on here, nor a way to tell when they change setup:
        // only that an unattended start has something to run.
        XCTAssertEqual(Ownership.revisions(501, running: (a, 501), sealed: (b, 502)), ["running": a, "startable": "1"])
        XCTAssertEqual(Ownership.revisions(501, running: nil, sealed: (b, 502)), ["startable": "1"])
        XCTAssertEqual(Ownership.revisions(501, running: (nil, 501), sealed: nil), [:], "mid-reload: no revision, not foreign")
        XCTAssertEqual(Ownership.revisions(501, running: nil, sealed: nil), [:])
    }

    // MARK: Search domain

    func testASearchDomainTravelsWithItsConfigurationAndIsPartOfItsRevision() throws {
        let s = Staging()
        let a = try s.stage("A", search: "tail1.ts.net", persist: true, uid: 501, epoch: s.epoch(for: 501))
        XCTAssertEqual(s.take(a.token)?.search, "tail1.ts.net")
        // None given: the VPN profile's, as before, and the same revision as before.
        let b = try s.stage("A", persist: true, uid: 501, epoch: s.epoch(for: 501))
        XCTAssertNil(s.take(b.token)?.search)
        XCTAssertEqual(b.revision, Staging.revision("A"))
        // A new domain alone is a new revision: what runs and what is sealed tell it apart.
        let revisions = Set([nil, "", "tail1.ts.net", "tail2.ts.net"].map { Staging.revision("A", search: $0) })
        XCTAssertEqual(revisions.count, 4)
    }

    func testOnlyATailnetDomainIsASearchDomain() {
        for good in ["tail1234.ts.net", "example.com", "home.example.co.uk", "a.b", "x-1.y-2.example", String(repeating: "a", count: 63) + ".com"] {
            XCTAssertTrue(Staging.isSearchDomain(good), good)
        }
        // Anything the compiler would never write searches nothing.
        for bad in ["", "com", "ts.net", "co.uk", "com.au", ".example.com", "example.com.", "Example.com", "a..b", "-a.example", "a-.example",
                    "ex ample.com", "exämple.com", "ex_ample.com", String(repeating: "a", count: 64) + ".com",
                    Array(repeating: "abcdefgh", count: 32).joined(separator: ".")] {
            XCTAssertFalse(Staging.isSearchDomain(bad), bad)
        }
    }

    func testSealRevisionWithoutDNSRulesMatchesBeforeProtectedScope() throws {
        let setup = Setup(routes: [], defaultRoute: DIRECT, apps: [:])
        let input = Compiler.Input(setup: setup, links: [:], apps: [:], selfPattern: "")
        let config = try Compiler.compile(input)
        XCTAssertEqual(Staging.revision(config, search: Compiler.searchDomain(input)),
                       "eb07bb36490dcf22f89c015e6d6bb4e947706be95a831dedd50f54f30e057e8a")
    }

    func testPausedSealUsesCurrentDNSRulesForKeyAndCompilerInput() throws {
        let rule = DnsRule(names: "lab.example", server: "192.0.2.53", via: .wireGuard)
        let edited = DnsRule(names: rule.names, server: "192.0.2.54", via: rule.via)
        let ruleFree = Setup(routes: [], defaultRoute: DIRECT, apps: [:])
        var record = ruleFree
        record.prefs.dnsRules = [rule]

        func candidate(record: Setup, rules: [DnsRule]) throws -> (key: SealKey, input: Compiler.Input) {
            var desired = ruleFree
            desired.prefs.dnsRules = rules
            let kept = try XCTUnwrap(Lifecycle.protected(record: record, linked: [], store: desired))
            let setup = Sites.withDomain(kept, of: desired)
            let input = Compiler.Input(setup: setup, links: [:], apps: [:], selfPattern: "", siteDomain: .given(Sites.tailnet(of: setup)))
            return Lifecycle.pausedSeal(input, desired: desired)
        }

        let original = try candidate(record: record, rules: [rule])
        for rules in [[edited], []] {
            let changed = try candidate(record: record, rules: rules)
            XCTAssertEqual(changed.input.setup, original.input.setup)
            XCTAssertEqual(changed.input.protectedScope, rules)
            XCTAssertEqual(changed.key.protectedScope, changed.input.protectedScope)
            XCTAssertNotEqual(changed.key, original.key)
            XCTAssertEqual(changed.key, try candidate(record: record, rules: rules).key)
        }

        let legacy = try candidate(record: ruleFree, rules: [])
        XCTAssertEqual(legacy.key.protectedScope, [])
        let config = try Compiler.compile(legacy.input)
        XCTAssertEqual(Staging.revision(config, search: legacy.key.search),
                       "eb07bb36490dcf22f89c015e6d6bb4e947706be95a831dedd50f54f30e057e8a")
    }

    func testConnectionUsesTheSharedPausedSealBuilder() throws {
        // Connection is app-only. Keep its call to the builder exercised above covered without starting the VPN.
        let file = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appending(path: "App/Engine/Connection.swift")
        let source = try String(contentsOf: file, encoding: .utf8)
        let sealPause = try XCTUnwrap(source.range(of: "private func sealPause("))
        let nextMethod = try XCTUnwrap(source.range(of: "private func ", range: sealPause.upperBound..<source.endIndex))
        XCTAssertTrue(source[sealPause.upperBound..<nextMethod.lowerBound].contains("return Lifecycle.pausedSeal("))
    }

    func testTheSealedCopyKeepsItsSearchDomain() throws {
        func decoded(_ text: String) throws -> String? { try XCTUnwrap(SealedPolicy.decode(Data(text.utf8))).search }
        XCTAssertEqual(try XCTUnwrap(SealedPolicy.decode(XCTUnwrap(SealedPolicy.encode("{}", owner: 501, search: "tail1.ts.net")))).search, "tail1.ts.net")
        // Explicitly none stays none: it never brings back the domain an older app left in the VPN profile.
        XCTAssertEqual(try XCTUnwrap(SealedPolicy.decode(XCTUnwrap(SealedPolicy.encode("{}", owner: 501, search: "")))).search, "")
        XCTAssertNil(try XCTUnwrap(SealedPolicy.decode(XCTUnwrap(SealedPolicy.encode("{}", owner: 501)))).search)
        // Sealed by the previous version (no search): the VPN profile's, as then.
        XCTAssertNil(try decoded(#"{"config":"{}","owner":501}"#))
        XCTAssertEqual(try decoded(#"{"config":"{}","owner":501,"search":"com"}"#), "")
        XCTAssertNil(try decoded(#"{"config":"{}","owner":501,"search":1}"#))
    }

    // MARK: Sealing without running

    func testOnlyTheEnginesOwnerSealsAndNeverLate() {
        func may(_ owner: uid_t?, epoch: (Int, Int) = (3, 3), engine: (Int, Int) = (5, 5), seals: (Int, Int) = (7, 7)) -> [String: String]? {
            Ownership.maySeal(501, running: owner, epoch: epoch, engine: engine, seals: seals)
        }
        // Their engine runs (or failed a reload: still theirs), nothing happened since they asked.
        XCTAssertNil(may(501))
        XCTAssertNil(may(nil)?["foreign"])
        XCTAssertNotNil(may(nil), "nothing runs: no new way to replace another user's copy")
        XCTAssertEqual(may(502)?["foreign"], "1")
        XCTAssertNotNil(may(501, epoch: (3, 4)), "signed out since asking")
        XCTAssertNotNil(may(501, engine: (5, 6)), "restarted or reloaded since asking (a persist:false restart withdraws nothing)")
        XCTAssertNotNil(may(501, seals: (7, 8)), "withdrawn since asking: a failed persisting reload, a newer seal, a drop")
    }

    func testACopyKeptForASignedOutUserGoesOnceItCanBeRead() {
        XCTAssertEqual(Ownership.signedOut(.owner(501), forgotten: { $0 == 501 }), 501)
        // Someone else's copy, or one of a user who didn't sign out meanwhile: kept.
        XCTAssertNil(Ownership.signedOut(.owner(502), forgotten: { $0 == 501 }))
        XCTAssertNil(Ownership.signedOut(.owner(501), forgotten: { _ in false }))
        for seal in [Ownership.Seal.none, .legacy, .unreadable] { XCTAssertNil(Ownership.signedOut(seal, forgotten: { _ in true }), "\(seal)") }
    }

    // MARK: Tailscale identity

    /// RFC 7748's X25519 test vector: Alice's private and public keys.
    private let nodePrivate = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
    private let nodePublic = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"

    /// tsnet's state as its FileStore writes it (every value base64), with the layout the pinned version reads at a start.
    private func state(machine: String? = "privkey:" + String(repeating: "1", count: 64), current: String? = "profile-ab12",
                       profile: String = "profile-ab12", control: Any? = "https://controlplane.tailscale.com", node: Any? = nil,
                       nodeID: Any? = "nABC", known: [String: Any]? = nil) -> String {
        var prefs: [String: Any] = ["RouteAll": true]
        prefs["ControlURL"] = control
        var persist: [String: Any] = [:]
        persist["PrivateNodeKey"] = node ?? "privkey:" + nodePrivate
        persist["NodeID"] = nodeID
        prefs["Config"] = persist
        let login: [String: Any] = known ?? ["ID": "ab12", "Name": "me@example.com", "Key": "profile-ab12", "NodeID": "nABC",
                                             "ControlURL": "https://controlplane.tailscale.com"]
        var keys: [String: String] = [:]
        keys["_machinekey"] = machine.map { Data($0.utf8).base64EncodedString() }
        keys["_current-profile"] = current.map { Data($0.utf8).base64EncodedString() }
        keys["_profiles"] = try! JSONSerialization.data(withJSONObject: ["ab12": login]).base64EncodedString()
        keys[profile] = try! JSONSerialization.data(withJSONObject: prefs).base64EncodedString()
        return String(decoding: try! JSONSerialization.data(withJSONObject: keys), as: UTF8.self)
    }

    func testDeviceFeedCarriesTheLocalLoginEvenWithNoOtherDevices() throws {
        let snapshot = EngineWire.DeviceSnapshot(state: "Running", groups: [], network: "tailnet.example", login: "ada@example.com")
        var feed = EngineWire.DeviceFeed()
        let data = try XCTUnwrap(feed.update(snapshot.devices))
        let devices = try XCTUnwrap(EngineWire.DeviceEvent.decode(data)?.devices)
        XCTAssertEqual(devices.login, snapshot.login)
        XCTAssertEqual(devices.network, snapshot.network)
        XCTAssertTrue(devices.owners.isEmpty)
    }

    func testAccountScopesTheReportedIdentity() {
        var a = TailscaleIdentity.Tracker(owner: 501), b = TailscaleIdentity.Tracker(owner: 501, account: "abcd1234")
        a.read(state())
        b.read(state())
        XCTAssertNotNil(a.told)
        XCTAssertNotEqual(a.told?.sealed.id, b.told?.sealed.id)
    }

    func testTheNodeIdentityIsReadFromTheCurrentProfile() throws {
        let id = try XCTUnwrap(TailscaleIdentity.parse(state()))
        XCTAssertEqual(id.control, "https://controlplane.tailscale.com")
        XCTAssertEqual(id.node.map { String(format: "%02x", $0) }.joined(), nodePublic)
        XCTAssertEqual(id.nodeID, "nABC")
        let headscale = state(control: "https://hs.example.com", known: ["ID": "ab12", "Key": "profile-ab12", "NodeID": "nABC", "ControlURL": "https://hs.example.com"])
        XCTAssertEqual(TailscaleIdentity.parse(headscale)?.control, "https://hs.example.com")
        // A known profile that doesn't record its server doesn't contradict the profile's own.
        XCTAssertNotNil(TailscaleIdentity.parse(state(known: ["ID": "ab12", "Key": "profile-ab12", "NodeID": "nABC"])))
    }

    func testNoIdentityWithoutAllOfIt() {
        let zero = "privkey:" + String(repeating: "0", count: 64)
        let cases: [(String, String)] = [
            ("no machine key", state(machine: nil)),
            ("zero machine key", state(machine: zero)),
            ("machine key not a key", state(machine: "x")),
            ("no current profile", state(current: nil)),
            ("current profile missing", state(current: "profile-other")),
            ("not a profile key", state(current: "_machinekey", profile: "_machinekey")),
            ("signed out: zero node key", state(node: zero)),
            ("no node key", state(node: NSNull())),
            ("short node key", state(node: "privkey:abcd")),
            ("uppercase hex", state(node: "privkey:" + nodePrivate.uppercased())),
            ("not hex", state(node: "privkey:" + String(repeating: "g", count: 64))),
            ("public key in its place", state(node: "nodekey:" + nodePublic)),
            ("no node id", state(nodeID: nil)),
            ("empty node id", state(nodeID: "")),
            ("no control server", state(control: nil)),
            ("empty control server", state(control: "")),
            ("not among the known profiles", state(known: ["ID": "ab12", "Key": "profile-other", "NodeID": "nABC"])),
            ("known as another node", state(known: ["ID": "ab12", "Key": "profile-ab12", "NodeID": "nOTHER"])),
            ("known with another server", state(known: ["ID": "ab12", "Key": "profile-ab12", "NodeID": "nABC", "ControlURL": "https://hs.example.com"])),
            ("known without an ID", state(known: ["Key": "profile-ab12", "NodeID": "nABC"])),
            ("known under another ID", state(known: ["ID": "cd34", "Key": "profile-ab12", "NodeID": "nABC"])),
            ("not JSON", "x"),
            ("empty", ""),
            ("an array", "[]"),
        ]
        for (name, s) in cases { XCTAssertNil(TailscaleIdentity.parse(s), name) }
    }

    func testTheIdentityIsBoundToTheUserTheServerAndTheNode() throws {
        let node = try XCTUnwrap(TailscaleIdentity.parse(state())).node
        let id = TailscaleIdentity.id(owner: 501, control: "https://controlplane.tailscale.com", node: node)
        XCTAssertEqual(id.count, 64)
        XCTAssertEqual(id, TailscaleIdentity.id(owner: 501, control: "https://controlplane.tailscale.com", node: node))
        XCTAssertNotEqual(id, TailscaleIdentity.id(owner: 502, control: "https://controlplane.tailscale.com", node: node))
        XCTAssertNotEqual(id, TailscaleIdentity.id(owner: 501, control: "https://hs.example.com", node: node))
        // A rotated node key is a new enrolment.
        XCTAssertNotEqual(id, TailscaleIdentity.id(owner: 501, control: "https://controlplane.tailscale.com", node: Data(repeating: 9, count: 32)))
        XCTAssertFalse(id.contains(nodePublic) || id.contains(nodePrivate))
    }

    func testTheIdentityIsToldOnlyOnceSealedAndAsLongAsWhatIsSealedIsWhatRuns() throws {
        let enrolled = state(), other = state(node: "privkey:" + String(repeating: "2", count: 64))
        var t = TailscaleIdentity.Tracker(owner: 501)
        // A new node: nothing sealed yet, then its first state with keys.
        t.read(nil)
        XCTAssertNil(t.told)
        t.wrote(state(machine: nil))
        XCTAssertNil(t.told, "no identity in it yet")
        t.wrote(enrolled)
        let first = try XCTUnwrap(t.told)
        XCTAssertEqual(first.node, "nABC")
        XCTAssertFalse(first.sealed.restored, "only written so far")
        XCTAssertEqual(first.sealed.control, "https://controlplane.tailscale.com")
        // The next start (or reload) reads it back from the seal.
        t.reset()
        XCTAssertNil(t.told, "nothing told until the new engine read its state")
        t.read(enrolled)
        XCTAssertEqual(t.told?.sealed.id, first.sealed.id)
        XCTAssertEqual(t.told?.sealed.restored, true)
        t.wrote(enrolled)
        XCTAssertEqual(t.told?.sealed.restored, true, "the same identity sealed again")
        // A rotated key, sealed: a new enrolment, not one read back.
        t.wrote(other)
        XCTAssertNotEqual(t.told?.sealed.id, first.sealed.id)
        XCTAssertEqual(t.told?.sealed.restored, false)
        // A failed write: nothing told, even after a later write succeeds (it could seal an older profile beside newer keys),
        // until the state is read again.
        t.failed()
        XCTAssertNil(t.told)
        t.wrote(enrolled)
        XCTAssertNil(t.told)
        t.read(enrolled)
        XCTAssertNotNil(t.told)
        // Signing out removes the node key: nothing to tell.
        t.wrote(state(node: "privkey:" + String(repeating: "0", count: 64)))
        XCTAssertNil(t.told)
        // A state that can't be read tells nothing.
        t.read(nil)
        XCTAssertNil(t.told)
        // Bound to the user.
        var u = TailscaleIdentity.Tracker(owner: 502)
        u.read(enrolled)
        XCTAssertNotEqual(u.told?.sealed.id, first.sealed.id)
    }

    // MARK: Wire

    func testTailnetDNSReadsOnlyTheLatestPendingStatus() {
        let work = DispatchQueue(label: "test.engine")
        let reader = DispatchQueue(label: "test.dns")
        let dns = TailscaleDNSRead(work: work, reader: reader)
        let reads = Mutex<[String]>([])
        let delivered = Mutex<[String]>([])

        work.suspend()
        for i in 0..<100 {
            dns.submit("Running", prepare: {
                { reads.withLock { $0.append(String(i)) }; return String(i) }
            }, deliver: { report, current in
                if current(), let report { delivered.withLock { $0.append(report) } }
            })
        }
        work.resume()
        work.sync {}
        reader.sync {}
        work.sync {}
        XCTAssertEqual(reads.withLock { $0 }, ["99"])
        XCTAssertEqual(delivered.withLock { $0 }, ["99"])
    }

    func testTailnetDNSDeadlineDropsAStalledReadWithoutHoldingEngineWork() {
        let work = DispatchQueue(label: "test.engine")
        let reader = DispatchQueue(label: "test.dns")
        let time = Mutex(DispatchTime.now())
        let dns = TailscaleDNSRead(work: work, reader: reader, now: { time.withLock { $0 } })
        let entered = DispatchSemaphore(value: 0)
        let release = DispatchSemaphore(value: 0)
        let engineWork = DispatchSemaphore(value: 0)
        let delivered = Mutex(false)

        dns.submit("Running", prepare: {
            {
                entered.signal()
                _ = release.wait(timeout: .now() + 2)
                return "late report"
            }
        }, deliver: { _, _ in delivered.withLock { $0 = true } })

        XCTAssertEqual(entered.wait(timeout: .now() + 1), .success)
        time.withLock { $0 = $0 + .seconds(5) }
        work.async { engineWork.signal() }
        XCTAssertEqual(engineWork.wait(timeout: .now() + 1), .success)
        release.signal()
        reader.sync {}
        work.sync {}
        XCTAssertFalse(delivered.withLock { $0 })
    }

    func testTailnetDNSDoesNotReadOutsideRunningOrAfterStop() {
        let work = DispatchQueue(label: "test.engine")
        let reader = DispatchQueue(label: "test.dns")
        let dns = TailscaleDNSRead(work: work, reader: reader)
        let live = Mutex(true)
        let reads = Mutex(0)
        let prepare: TailscaleDNSRead.Prepare = {
            guard live.withLock({ $0 }) else { return nil }
            return { reads.withLock { $0 += 1 }; return nil }
        }
        let deliver: TailscaleDNSRead.Deliver = { _, _ in XCTFail("Unexpected DNS follow-up") }
        for state in ["Starting", "NeedsLogin", "NeedsMachineAuth", "Stopped", ""] {
            dns.submit(state, prepare: prepare, deliver: deliver)
            work.sync {}
            reader.sync {}
            work.sync {}
        }
        XCTAssertEqual(reads.withLock { $0 }, 0)

        work.suspend()
        dns.submit("Running", prepare: prepare, deliver: deliver)
        dns.cancel() // The relay cleared its Running status before the queued work began.
        work.resume()
        work.sync {}
        reader.sync {}
        work.sync {}
        XCTAssertEqual(reads.withLock { $0 }, 0)

        work.suspend()
        dns.submit("Running", prepare: prepare, deliver: deliver)
        live.withLock { $0 = false } // The engine stopped before the queued work began.
        work.resume()
        work.sync {}
        reader.sync {}
        work.sync {}
        XCTAssertEqual(reads.withLock { $0 }, 0)
    }

    /// Every Running status asks (an admin's DNS change shows no status change): reads still start a timeout apart,
    /// and the latest request is the one read, so an identical update can't be lost or flood the engine.
    func testTailnetDNSReadsAreSpacedAndTheLatestRequestIsRead() {
        let work = DispatchQueue(label: "test.engine")
        let dns = TailscaleDNSRead(work: work, timeout: .milliseconds(300))
        let starts = Mutex<[DispatchTime]>([])
        let reports = Mutex<[String]>([])
        let done = DispatchSemaphore(value: 0)
        func ask(_ value: String) {
            dns.submit("Running", prepare: { { starts.withLock { $0.append(.now()) }; return value } }, deliver: { report, current in
                if let report, current() { reports.withLock { $0.append(report) }; done.signal() }
            })
        }
        ask("first")
        XCTAssertEqual(done.wait(timeout: .now() + 2), .success)
        ask("second"); ask("third")
        XCTAssertEqual(done.wait(timeout: .now() + 2), .success)
        work.sync {}
        XCTAssertEqual(reports.withLock { $0 }, ["first", "third"])
        let s = starts.withLock { $0 }
        XCTAssertEqual(s.count, 2)
        if s.count == 2 { XCTAssertGreaterThanOrEqual(s[1].uptimeNanoseconds - s[0].uptimeNanoseconds, 280_000_000) }
    }

    func testTailnetDNSRetriesOneUnavailableReport() {
        assertTailnetDNSRetry(secondReport: #"{"available":true}"#)
    }

    func testTailnetDNSStopsAfterAnUnavailableRetry() {
        assertTailnetDNSRetry(secondReport: #"{"available":false}"#)
    }

    private func assertTailnetDNSRetry(secondReport: String) {
        let work = DispatchQueue(label: "test.engine")
        let reader = DispatchQueue(label: "test.dns")
        let dns = TailscaleDNSRead(work: work, reader: reader, timeout: .milliseconds(200))
        let unavailable = #"{"available":false}"#
        let reads = Mutex(0)
        let starts = Mutex<[DispatchTime]>([])
        let reports = Mutex<[String]>([])
        let delivered = DispatchSemaphore(value: 0)
        let thirdRead = DispatchSemaphore(value: 0)

        dns.submit("Running", prepare: {
            starts.withLock { $0.append(.now()) }
            return {
                let attempt = reads.withLock { count in
                    count += 1
                    return count
                }
                if attempt == 3 { thirdRead.signal() }
                return attempt == 1 ? unavailable : secondReport
            }
        }, deliver: { report, current in
            if let report, current() {
                reports.withLock { $0.append(report) }
                delivered.signal()
            }
        })

        XCTAssertEqual(delivered.wait(timeout: .now() + 2), .success)
        let retry = delivered.wait(timeout: .now() + 2)
        XCTAssertEqual(retry, .success, "An unavailable report should be retried without another status")
        guard retry == .success else { return }
        XCTAssertEqual(thirdRead.wait(timeout: .now() + .milliseconds(400)), .timedOut)
        XCTAssertEqual(reads.withLock { $0 }, 2)
        XCTAssertEqual(reports.withLock { $0 }, [unavailable, secondReport])
        let times = starts.withLock { $0 }
        if times.count == 2 {
            XCTAssertGreaterThanOrEqual(times[1].uptimeNanoseconds - times[0].uptimeNanoseconds, 190_000_000)
        }
    }

    func testTailnetDNSDeadlineStartsTheNextReadBeforeTheStalledReadReturns() {
        let work = DispatchQueue(label: "test.engine")
        let reader = DispatchQueue(label: "test.dns", attributes: .concurrent)
        let dns = TailscaleDNSRead(work: work, reader: reader, timeout: .milliseconds(200))
        let entered = DispatchSemaphore(value: 0)
        let release = DispatchSemaphore(value: 0)
        let delivered = DispatchSemaphore(value: 0)
        let reports = Mutex<[String]>([])
        let record: TailscaleDNSRead.Deliver = { report, current in
            if let report, current() {
                reports.withLock { $0.append(report) }
                delivered.signal()
            }
        }
        dns.submit("Running", prepare: {
            {
                entered.signal()
                _ = release.wait(timeout: .now() + 4)
                return "stale"
            }
        }, deliver: record)
        XCTAssertEqual(entered.wait(timeout: .now() + 1), .success)
        dns.submit("Running", prepare: { { "fresh" } }, deliver: record)
        XCTAssertEqual(delivered.wait(timeout: .now() + 2), .success)
        release.signal()
        reader.sync(flags: .barrier) {}
        work.sync {}
        XCTAssertEqual(reports.withLock { $0 }, ["fresh"])
    }

    func testTailnetDNSUnavailableIsDifferentFromAnAbsentField() throws {
        let ordinary = EngineWire.Tailscale(backendState: "Running", suffix: "", nodes: [])
        let frame = EngineWire.TailscaleDNS(report: nil)
        let encoder = JSONEncoder()
        let decoder = JSONDecoder()
        let oldBytes = try encoder.encode(ordinary)
        let dnsBytes = try encoder.encode(frame)
        XCTAssertNil(try decoder.decode(EngineWire.TailscaleDNS.self, from: oldBytes).dnsConfig)
        XCTAssertEqual(try decoder.decode(EngineWire.TailscaleDNS.self, from: dnsBytes).dnsConfig, #"{"available":false}"#)
        XCTAssertThrowsError(try decoder.decode(EngineWire.Tailscale.self, from: dnsBytes))
        XCTAssertThrowsError(try decoder.decode(LegacyTailscaleStatus.self, from: dnsBytes))
        XCTAssertNotEqual(dnsBytes.first, EngineWire.DeviceEvent.tag)
    }

    func testTailscaleStatusCallbacksSendBeforeSchedulingDNS() throws {
        // The host-less test target does not load Libbox or CommandSession. Check the actual callback call sites.
        let file = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appending(path: "Tunnel/CommandXPC.swift")
        let source = try String(contentsOf: file, encoding: .utf8)
        let relay = try XCTUnwrap(source.range(of: "fileprivate final class TailscaleRelay"))
        let end = try XCTUnwrap(source.range(of: "private final class STUNRelay", range: relay.upperBound..<source.endIndex))
        let body = source[relay.upperBound..<end.lowerBound]
        XCTAssertFalse(body.contains(".async"))
        XCTAssertFalse(body.contains(".sync"))
        XCTAssertFalse(body.contains("enqueueTailscaleStatus"))
        let statusSend = try XCTUnwrap(body.range(of: "guard session?.send(engine: engine, { $0.tailscale(data) })"))
        let dnsSubmit = try XCTUnwrap(body.range(of: "dns.submit(update.backendState"))
        XCTAssertLessThan(statusSend.lowerBound, dnsSubmit.lowerBound)
        XCTAssertTrue(body.contains("if sendStatus() { sendDevices(snapshot.devices) }"))
        XCTAssertTrue(body.contains("session?.send(engine: engine, data: false) { $0.lost() }"))
    }

    // Frozen before dnsConfig was added to the wire format.
    private nonisolated struct LegacyTailscaleStatus: Codable, Sendable {
        struct Node: Codable, Sendable {
            var name: String
            var ip: String
            var online: Bool
            var id: String
            var exit = false

            init(from decoder: Decoder) throws {
                enum Key: String, CodingKey { case name, ip, online, id, exit }
                let c = try decoder.container(keyedBy: Key.self)
                name = try c.decode(String.self, forKey: .name)
                ip = try c.decode(String.self, forKey: .ip)
                online = try c.decode(Bool.self, forKey: .online)
                id = try c.decode(String.self, forKey: .id)
                exit = try c.decodeIfPresent(Bool.self, forKey: .exit) ?? false
            }
        }

        struct SealedIdentity: Codable, Sendable, Equatable {
            var id: String
            var control: String
            var restored: Bool
        }

        var authURL: String?
        var backendState: String
        var suffix: String
        var nodes: [Node]
        var exitNode: String?
        var sealed: SealedIdentity?
    }

    func testOlderTailscaleStatusDecoderAcceptsDNSPayload() throws {
        let status = EngineWire.Tailscale(
            authURL: "https://login.example.com", backendState: "Running", suffix: "tail1.ts.net",
            nodes: [.init(name: "a", ip: "100.64.0.1", online: true, id: "n1", exit: true)],
            exitNode: "n1", sealed: .init(id: "x", control: "https://controlplane.tailscale.com", restored: true),
            dnsConfig: #"{"available":false}"#)
        let wire = try JSONEncoder().encode(status)
        let fields = try XCTUnwrap(JSONSerialization.jsonObject(with: wire) as? [String: Any])
        XCTAssertEqual(try XCTUnwrap(fields["dnsConfig"] as? String), status.dnsConfig)

        let decoded = try JSONDecoder().decode(LegacyTailscaleStatus.self, from: wire)
        XCTAssertEqual(decoded.authURL, status.authURL)
        XCTAssertEqual(decoded.backendState, status.backendState)
        XCTAssertEqual(decoded.suffix, status.suffix)
        XCTAssertEqual(decoded.exitNode, status.exitNode)
        XCTAssertEqual(decoded.nodes.count, 1)
        let peer = try XCTUnwrap(decoded.nodes.first)
        XCTAssertEqual(peer.name, "a")
        XCTAssertEqual(peer.ip, "100.64.0.1")
        XCTAssertTrue(peer.online)
        XCTAssertEqual(peer.id, "n1")
        XCTAssertTrue(peer.exit)
        XCTAssertEqual(decoded.sealed, .init(id: "x", control: "https://controlplane.tailscale.com", restored: true))
    }

    func testTailscaleStatusFromAnOlderExtensionStillDecodes() throws {
        let old = #"{"backendState":"Running","nodes":[{"id":"n1","ip":"100.64.0.1","name":"a","online":true}],"suffix":"tail1.ts.net"}"#
        let u = try JSONDecoder().decode(EngineWire.Tailscale.self, from: Data(old.utf8))
        XCTAssertEqual(u.nodes.first?.exit, false)
        XCTAssertNil(u.exitNode)
        XCTAssertNil(u.sealed)
        XCTAssertNil(u.dnsConfig)
        let encodedOld = try JSONEncoder().encode(u)
        let oldFields = try XCTUnwrap(JSONSerialization.jsonObject(with: encodedOld) as? [String: Any])
        XCTAssertNil(oldFields["dnsConfig"])
        var now = u
        now.dnsConfig = #"{"available":false}"#
        now.nodes[0].exit = true
        now.exitNode = "n1"
        now.sealed = .init(id: "x", control: "https://controlplane.tailscale.com", restored: true)
        let back = try JSONDecoder().decode(EngineWire.Tailscale.self, from: JSONEncoder().encode(now))
        XCTAssertEqual(back.nodes.first?.exit, true)
        XCTAssertEqual(back.exitNode, "n1")
        XCTAssertEqual(back.sealed, now.sealed)
        XCTAssertEqual(back.dnsConfig, now.dnsConfig)
    }

    // MARK: Deadline

    func testAnEngineCallThatDoesNotAnswerIsCutOffAndAnswersNothing() {
        // In time: its own answer, and nothing cancelled, then or later.
        final class Count: @unchecked Sendable {
            private let lock = NSLock()
            private var n = 0
            func add() { lock.withLock { n += 1 } }
            var value: Int { lock.withLock { n } }
        }
        let calls = Count()
        XCTAssertEqual(Deadline.run(0.2, cancel: { calls.add() }) { true }, true)
        XCTAssertEqual(Deadline.run(0.2, cancel: { calls.add() }) { false }, false)
        Thread.sleep(forTimeInterval: 0.5)
        XCTAssertEqual(calls.value, 0)
        // One that only returns once cancelled: cut off, and no answer, even if it then reports one.
        let cancelled = DispatchSemaphore(value: 0)
        let start = Date()
        let r = Deadline.run(0.2, cancel: { calls.add(); cancelled.signal() }) {
            cancelled.wait(timeout: .now() + 5) == .success
        }
        XCTAssertNil(r)
        XCTAssertLessThan(Date().timeIntervalSince(start), 3)
        Thread.sleep(forTimeInterval: 0.3)
        XCTAssertEqual(calls.value, 1)
    }

    // MARK: Setup stamps

    /// An unattended start runs the sealed copy only while it carries the latest stamp noted for its owner; otherwise the
    /// noted fallback, or nothing. Nothing noted (an app older than stamps) and the sign-out fallback start as before.
    func testAnUnattendedStartRunsOnlyACopyOfTheLatestSetup() {
        typealias S = SetupStamp
        XCTAssertEqual(S.unattended(sealed: "a", fallbackCopy: false, noted: .stamp("a"), hasFallback: true), .sealed)
        XCTAssertEqual(S.unattended(sealed: "a", fallbackCopy: false, noted: .stamp("b"), hasFallback: true), .fallback)
        XCTAssertEqual(S.unattended(sealed: "a", fallbackCopy: false, noted: .stamp("b"), hasFallback: false), .refused)
        XCTAssertEqual(S.unattended(sealed: nil, fallbackCopy: false, noted: .stamp("b"), hasFallback: true), .fallback)
        XCTAssertEqual(S.unattended(sealed: nil, fallbackCopy: false, noted: .none, hasFallback: false), .sealed)
        XCTAssertEqual(S.unattended(sealed: "a", fallbackCopy: false, noted: .unreadable, hasFallback: false), .refused)
        XCTAssertEqual(S.unattended(sealed: nil, fallbackCopy: true, noted: .stamp("b"), hasFallback: false), .sealed)
    }

    /// The stamp travels in the sealed file; the note round-trips; only plain short ids are stamps.
    func testTheStampIsSealedWithTheCopyAndNotesRoundTrip() throws {
        let data = try XCTUnwrap(SealedPolicy.encode("{}", owner: 501, search: "", setup: "abc-1"))
        XCTAssertEqual(SetupStamp.of(sealed: data), "abc-1")
        XCTAssertEqual(SealedPolicy.decode(data)?.owner, 501)
        XCTAssertNil(SetupStamp.of(sealed: try XCTUnwrap(SealedPolicy.encode("{}", owner: 501))))
        let note = try XCTUnwrap(SetupStamp.encode(stamp: "s1", fallback: "{}"))
        XCTAssertEqual(SetupStamp.decode(note)?.stamp, "s1")
        XCTAssertEqual(SetupStamp.decode(note)?.fallback, "{}")
        XCTAssertNil(SetupStamp.decode(Data("{\"stamp\":\"\"}".utf8)))
        XCTAssertTrue(SetupStamp.valid(UUID().uuidString))
        XCTAssertTrue(SetupStamp.valid("outdated-\(UUID().uuidString)"))
        XCTAssertFalse(SetupStamp.valid(""))
        XCTAssertFalse(SetupStamp.valid("a b"))
        XCTAssertFalse(SetupStamp.valid(String(repeating: "a", count: 65)))
    }

    /// A staged configuration keeps the stamp it was built from.
    func testAStagedConfigurationKeepsItsStamp() throws {
        let staging = Staging()
        let t = try staging.stage("{}", persist: true, setup: "s1", uid: 501, epoch: 0)
        XCTAssertEqual(staging.take(t.token)?.setup, "s1")
    }

    private nonisolated final class LockFixture: Sendable {
        let path: String
        let identity: RenewalLockIdentity
        private let reference: Int32

        init(folder: URL) throws {
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false,
                                                    attributes: [.posixPermissions: 0o700])
            let path = folder.appending(path: RenewalLockIdentity.name).path
            self.path = path
            let fd = Darwin.open(path, O_RDONLY | O_CLOEXEC | O_CREAT | O_EXCL | O_NOFOLLOW, RenewalLockIdentity.currentMode)
            guard fd >= 0 else { throw Fail("Test sidecar could not be created") }
            var info = stat()
            guard fstat(fd, &info) == 0 else {
                Darwin.close(fd)
                throw Fail("Test sidecar identity not available")
            }
            reference = fd
            identity = .init(device: info.st_dev, inode: info.st_ino)
        }

        deinit { Darwin.close(reference) }

        func isLocked<T>(_ body: () throws -> T) throws -> T {
            let fd = Darwin.open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)
            guard fd >= 0 else { throw Fail("Test holder could not open sidecar") }
            defer { Darwin.close(fd) }
            guard flock(fd, LOCK_EX | LOCK_NB) == 0 else { throw Fail("Test holder could not lock sidecar") }
            return try body()
        }
    }

    private nonisolated final class LedgerFixture: Sendable {
        let owner = RenewalLedger.Owner(uid: 501, incarnation: UUID())
        let folder = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        let bytes = Data("synthetic tunnel".utf8)
        let setup = "synthetic-setup"
        let slotEpoch = UUID()
        let eligibility = RenewalLedger.Version(epoch: UUID(), sequence: 0)

        var slot: RenewalLedger.Version { .init(epoch: slotEpoch, sequence: 1) }
        var activationProof: RenewalLedger.ActivationProof {
            .init(priorSlot: .init(epoch: slotEpoch, sequence: 0), targetSlot: slot, eligibility: eligibility)
        }
        let anchor = Mutex<RenewalLedger.AnchorRead>(.missing)
        let key = Mutex<SymmetricKey?>(SymmetricKey(size: .bits256))
        let sync = Mutex(true)
        let lock: LockFixture

        init() throws { lock = try .init(folder: folder) }

        var vault: Sealed {
            Sealed(dir: folder, sync: { self.sync.withLock { $0 } },
                   key: { self.key.withLock { $0 } })
        }

        var ledger: RenewalLedger {
            RenewalLedger(vault: vault, lockIdentity: lock.identity, readAnchor: { uid in
                uid == self.owner.uid ? self.anchor.withLock { $0 } : .missing
            })
        }

        func record(_ phase: RenewalLedger.Phase, generation: UInt64 = 1,
                    revision: UInt64 = 2) -> RenewalLedger.Journal {
            let operation = RenewalLedger.Operation(generation: generation, revision: revision, nonce: UUID())
            let seal = RenewalLedger.SealStamp(owner: owner, operation: operation, setup: setup, bytes: bytes)
            let previousGeneration = phase == .withdrawn ? generation - 1 : generation
            let previousOperation = RenewalLedger.Operation(
                generation: previousGeneration, revision: revision - 1, nonce: UUID()
            )
            let previousPhase: RenewalLedger.Phase = phase == .active ? .withdrawn
                : (previousGeneration == 0 ? .enrolled : .active)
            let previous = RenewalLedger.Anchor(owner: owner, operation: previousOperation,
                phase: previousPhase, journalDigest: Data(repeating: 1, count: 32))
            return .init(format: 1, owner: owner, operation: operation, phase: phase,
                         priorAnchor: previous, priorSeal: nil,
                         activeSeal: phase == .active ? seal : nil, activationProof: phase == .active ? activationProof : nil)
        }

        func install(_ journal: RenewalLedger.Journal) throws -> Data {
            let encoded = try RenewalLedger.encode(journal)
            XCTAssertTrue(ledger.replaceJournal(journal, for: owner, bytes: encoded))
            anchor.withLock { $0 = .present(.stable(.binding(journal, bytes: encoded))) }
            return encoded
        }

        func admits(_ journal: RenewalLedger.Journal) -> Bool {
            ledger.matchesActiveSeal(owner: owner, setup: setup, seal: journal.activeSeal, bytes: bytes, slotVersion: slot)
        }

        func remove() { try? FileManager.default.removeItem(at: folder) }
    }

    func testMissingAndOneSidedLedgerNeverMatchASeal() throws {
        let f = try LedgerFixture()
        defer { f.remove() }
        let active = f.record(.active)
        XCTAssertEqual(f.ledger.read(f.owner), .missing)
        XCTAssertFalse(f.admits(active))

        let bytes = try RenewalLedger.encode(active)
        XCTAssertTrue(f.ledger.replaceJournal(active, for: f.owner, bytes: bytes))
        XCTAssertEqual(f.ledger.read(f.owner), .unavailable)
        XCTAssertFalse(f.admits(active))

        f.anchor.withLock { $0 = .present(.stable(.binding(active, bytes: bytes))) }
        XCTAssertTrue(f.admits(active))
        XCTAssertTrue(f.vault.write(RenewalLedger.name(for: f.owner.uid), nil))
        XCTAssertEqual(f.ledger.read(f.owner), .unavailable)
        XCTAssertFalse(f.admits(active))
    }

    func testReopenedLedgerRejectsOldActiveBytesAgainstWithdrawal() throws {
        let f = try LedgerFixture()
        defer { f.remove() }
        let active = f.record(.active)
        let oldBytes = try f.install(active)
        XCTAssertTrue(f.admits(active))

        let withdrawn = f.record(.withdrawn, generation: 2, revision: 3)
        _ = try f.install(withdrawn)
        guard case .verified(_, let saved) = f.ledger.read(f.owner) else {
            return XCTFail("Withdrawal did not survive reopen")
        }
        XCTAssertEqual(saved, withdrawn)
        XCTAssertFalse(f.admits(active))
        XCTAssertTrue(f.vault.write(RenewalLedger.name(for: f.owner.uid), oldBytes))
        XCTAssertEqual(f.ledger.read(f.owner), .unavailable)
        XCTAssertFalse(f.admits(active))
    }

    func testOldPhaseOfTheSameGenerationCannotReplaceActiveJournal() throws {
        let f = try LedgerFixture()
        defer { f.remove() }
        let withdrawn = f.record(.withdrawn, revision: 1)
        let oldBytes = try f.install(withdrawn)
        let active = f.record(.active, revision: 2)
        _ = try f.install(active)
        XCTAssertTrue(f.admits(active))

        let name = RenewalLedger.name(for: f.owner.uid)
        XCTAssertTrue(f.vault.write(name, oldBytes))
        XCTAssertEqual(f.ledger.read(f.owner), .unavailable)
        XCTAssertFalse(f.admits(active))
    }

    func testActiveLedgerBindsExactOwnerSetupOperationAndContent() throws {
        let f = try LedgerFixture()
        defer { f.remove() }
        let active = f.record(.active)
        _ = try f.install(active)
        let ledger = f.ledger
        let reusedUID = RenewalLedger.Owner(uid: f.owner.uid, incarnation: UUID())
        let foreign = RenewalLedger.Owner(uid: 502, incarnation: UUID())
        let otherOperation = f.record(.active)
        XCTAssertTrue(f.admits(active))
        XCTAssertEqual(ledger.read(reusedUID), .unavailable)
        XCTAssertEqual(ledger.read(foreign), .missing)
        XCTAssertFalse(ledger.matchesActiveSeal(owner: reusedUID, setup: f.setup, seal: active.activeSeal, bytes: f.bytes, slotVersion: f.slot))
        XCTAssertFalse(ledger.matchesActiveSeal(owner: foreign, setup: f.setup, seal: active.activeSeal, bytes: f.bytes, slotVersion: f.slot))
        XCTAssertFalse(ledger.matchesActiveSeal(owner: f.owner, setup: "new-setup", seal: active.activeSeal, bytes: f.bytes, slotVersion: f.slot))
        XCTAssertFalse(ledger.matchesActiveSeal(owner: f.owner, setup: f.setup, seal: nil, bytes: f.bytes, slotVersion: f.slot))
        XCTAssertFalse(ledger.matchesActiveSeal(owner: f.owner, setup: f.setup, seal: otherOperation.activeSeal, bytes: f.bytes, slotVersion: f.slot))
        XCTAssertFalse(ledger.matchesActiveSeal(owner: f.owner, setup: f.setup, seal: active.activeSeal, bytes: f.bytes + Data([1]), slotVersion: f.slot))
    }

    func testActiveSealRequiresDurableProofAndAnIndependentExactSlot() throws {
        let f = try LedgerFixture()
        defer { f.remove() }
        let active = f.record(.active)
        _ = try f.install(active)
        XCTAssertTrue(f.admits(active))
        XCTAssertFalse(f.ledger.matchesActiveSeal(owner: f.owner, setup: f.setup, seal: active.activeSeal,
                                                  bytes: f.bytes, slotVersion: nil))
        XCTAssertFalse(f.ledger.matchesActiveSeal(owner: f.owner, setup: f.setup, seal: active.activeSeal,
                                                  bytes: f.bytes, slotVersion: f.slot.successor))

        let proofless = RenewalLedger.Journal(format: active.format, owner: active.owner, operation: active.operation,
            phase: active.phase, priorAnchor: active.priorAnchor, priorSeal: active.priorSeal, activeSeal: active.activeSeal)
        let bytes = try f.install(proofless)
        XCTAssertEqual(f.ledger.read(f.owner), .verified(.binding(proofless, bytes: bytes), proofless))
        XCTAssertFalse(f.admits(proofless), "A perfectly readable legacy fact is not admission proof")
    }

    func testAnchorChecksExactJournalBytesAndStorageFailuresStayClosed() throws {
        let f = try LedgerFixture()
        defer { f.remove() }
        let active = f.record(.active)
        let bytes = try f.install(active)
        let name = RenewalLedger.name(for: f.owner.uid)
        let ledger = f.ledger
        // Same decoded JSON, different bytes. Comparing only the decoded fields would allow this.
        XCTAssertTrue(f.vault.write(name, bytes + Data([0x20])))
        XCTAssertEqual(ledger.read(f.owner), .unavailable)
        XCTAssertTrue(f.vault.write(name, bytes))
        XCTAssertTrue(f.admits(active))

        let savedKey = f.key.withLock { value in defer { value = nil }; return value }
        XCTAssertEqual(ledger.read(f.owner), .unavailable)
        f.key.withLock { $0 = savedKey }
        f.anchor.withLock { $0 = .unavailable }
        XCTAssertEqual(ledger.read(f.owner), .unavailable)
        XCTAssertFalse(f.admits(active))
        f.anchor.withLock { $0 = .present(.stable(.binding(active, bytes: bytes))) }
        XCTAssertTrue(f.vault.write(name, Data([0])))
        XCTAssertEqual(ledger.read(f.owner), .unavailable)
    }

    func testJournalWriteRefusesInvalidTransitionsFormatsAndOwners() throws {
        let f = try LedgerFixture()
        defer { f.remove() }
        let ledger = f.ledger
        let valid = f.record(.active)
        let bytes = try RenewalLedger.encode(valid)
        let reusedUID = RenewalLedger.Owner(uid: f.owner.uid, incarnation: UUID())
        XCTAssertFalse(ledger.replaceJournal(valid, for: reusedUID, bytes: bytes))
        XCTAssertFalse(ledger.replaceJournal(valid, for: f.owner, bytes: bytes + Data([0x20])))

        let operation = RenewalLedger.Operation(generation: 0, revision: UInt64.max, nonce: UUID())
        let badGeneration = RenewalLedger.Journal(format: 1, owner: f.owner, operation: operation,
            phase: .withdrawn, priorAnchor: valid.priorAnchor, priorSeal: nil, activeSeal: nil)
        let nonIncreasing = RenewalLedger.Journal(format: 1, owner: f.owner,
            operation: try XCTUnwrap(valid.priorAnchor).operation, phase: .active, priorAnchor: valid.priorAnchor,
            priorSeal: nil, activeSeal: valid.activeSeal)
        let unknownFormat = RenewalLedger.Journal(format: 2, owner: f.owner, operation: valid.operation,
            phase: .active, priorAnchor: valid.priorAnchor, priorSeal: nil, activeSeal: valid.activeSeal)
        for invalid in [badGeneration, nonIncreasing, unknownFormat] {
            XCTAssertThrowsError(try RenewalLedger.encode(invalid))
            let malformed = try JSONEncoder().encode(invalid)
            XCTAssertFalse(ledger.replaceJournal(invalid, for: f.owner, bytes: malformed))
        }
        let name = RenewalLedger.name(for: f.owner.uid)
        XCTAssertNil(try f.vault.open(name))

        // Even a matching high-water binding cannot make an unknown format readable.
        let unknown = try JSONEncoder().encode(unknownFormat)
        XCTAssertTrue(f.vault.write(name, unknown))
        f.anchor.withLock { $0 = .present(.stable(.binding(unknownFormat, bytes: unknown))) }
        XCTAssertEqual(ledger.read(f.owner), .unavailable)
        XCTAssertFalse(f.admits(valid))
    }

    func testJournalWriteRequiresExplicitSyncAndReadback() throws {
        let f = try LedgerFixture()
        defer { f.remove() }
        let pending = f.record(.withdrawn)
        let bytes = try RenewalLedger.encode(pending)
        let name = RenewalLedger.name(for: f.owner.uid)

        f.sync.withLock { $0 = false }
        let ledger = f.ledger
        XCTAssertFalse(ledger.replaceJournal(pending, for: f.owner, bytes: bytes))
        XCTAssertEqual(try f.vault.open(name), bytes, "The file rename was visible")
        XCTAssertEqual(ledger.read(f.owner), .unavailable, "The anchor was never advanced")

        let readFails = Sealed(dir: f.folder, sync: {
            f.key.withLock { $0 = nil }
            return true
        }, key: { f.key.withLock { $0 } })
        let locked = RenewalLedger(vault: readFails, lockIdentity: f.lock.identity, readAnchor: { _ in .missing })
        XCTAssertFalse(locked.replaceJournal(pending, for: f.owner, bytes: bytes))
        XCTAssertEqual(locked.read(f.owner), .unavailable)
    }

    private nonisolated final class PersistentSlotFixture: Sendable {
        enum Cut: Equatable, Sendable { case pendingBefore, pendingAfter, beforeWrite, readback, stableBefore, stableAfter }
        private let key: SymmetricKey
        private let pendingRead = Mutex(false)
        private let afterRename = Mutex(false)
        let base: TransitionFixture
        let version: RenewalSealSlot.Version
        let pin: Mutex<RenewalSealSlot.Protected?>
        let cut = Mutex<Cut?>(nil)
        let pinReads = Mutex(0)
        let syncCalls = Mutex(0)
        let onPinRead = Mutex<(@Sendable () -> Void)?>(nil)

        let usesJournalVault: Bool
        private let usesDiskSync: Bool

        init(sequence: UInt64 = 0, usesJournalVault: Bool = false,
             folder: URL? = nil, key: SymmetricKey = SymmetricKey(size: .bits256)) throws {
            let base = try TransitionFixture(folder: folder)
            let version = RenewalSealSlot.Version(epoch: UUID(), sequence: sequence)
            let vacancy = RenewalSealSlot.Envelope(format: 1, version: version, stamp: nil, bytes: nil)
            let bytes = try vacancy.encoded()
            self.base = base
            self.version = version
            self.usesJournalVault = usesJournalVault
            usesDiskSync = folder != nil
            self.key = key
            pin = Mutex(.stable(.init(version, bytes: bytes)))
            base.world.withLock { $0.slot = version }
            XCTAssertTrue(vault.write(RenewalSealSlot.name, bytes))
            XCTAssertTrue(vault.syncDirectory())
        }

        var vault: Sealed {
            if usesJournalVault { return base.vault }
            if usesDiskSync { return Sealed(dir: base.folder, key: { self.key }) }
            return Sealed(dir: base.folder, sync: {
                self.afterRename.withLock { $0 = true }
                self.syncCalls.withLock { $0 += 1 }
                return self.base.world.withLock { $0.cut != .journalSync }
            }, key: {
                let fault = self.cut.withLock { $0 }
                if fault == .readback, self.afterRename.withLock({ $0 }) { return nil }
                if fault == .beforeWrite, case .pending? = self.pin.withLock({ $0 }) {
                    // In pending, first access decrypts the compared predecessor. The next is the write.
                    return self.pendingRead.withLock { permitted in
                        guard !permitted else { return nil }
                        permitted = true
                        return self.key
                    }
                }
                return self.key
            })
        }

        func inject(_ fault: Cut?) {
            pendingRead.withLock { $0 = false }
            afterRename.withLock { $0 = false }
            cut.withLock { $0 = fault }
            syncCalls.withLock { $0 = 0 }
        }

        var slot: RenewalSealSlot {
            let ledger = usesJournalVault ? base.ledger
                : RenewalLedger(vault: vault, lockIdentity: base.lock.identity, readAnchor: { _ in .missing })
            return makeSlot(ledger: ledger)
        }

        func makeSlot(ledger: RenewalLedger) -> RenewalSealSlot {
            .init(ledger: ledger, readPin: {
                self.pinReads.withLock { $0 += 1 }
                self.onPinRead.withLock { $0 }?()
                return self.pin.withLock { $0 }
            },
                  compareAndAdvance: { old, new, eligible in
                      let failure = self.cut.withLock { $0 }
                      return self.pin.withLock { pin in
                          self.base.world.withLock { state in
                              if case .stable = new, state.cut == .ownerSwitchAtStablePin {
                                  state.owner = self.base.other
                                  state.owner = self.base.owner
                              }
                              guard pin == old, eligible(state.renewalEvidence()) else { return false }
                              switch new {
                              case .pending:
                                  guard failure != .pendingBefore else { return false }
                                  pin = new
                                  return failure != .pendingAfter
                              case .stable:
                                  guard failure != .stableBefore else { return false }
                                  pin = new
                                  return failure != .stableAfter
                              }
                          }
                      }
                  })
        }

        var url: URL { base.folder.appending(path: RenewalSealSlot.name) }

        func withdraw(_ owner: RenewalLedger.Owner) throws -> RenewalTransitions.Request {
            let enrolled = try base.enroll(owner)
            base.world.withLock { $0.owner = owner }
            let request = base.request(after: enrolled, revision: 1)
            let withdrawal = base.withdrawal(request, setup: base.setup)
            let response = base.makeController(slot: slot).withdraw(withdrawal)
            XCTAssertEqual(response, .committed(.init(owner: owner, operation: request.operation, phase: .withdrawn)))
            return base.request(after: try base.anchor(owner), revision: 2)
        }
    }

    func testOldWriterMarkerRefusesNewTransition() throws {
        let f = try TransitionFixture()
        defer { f.remove() }
        let enrolled = try f.enroll(f.owner)
        let request = f.withdrawal(f.request(after: enrolled, revision: 1), setup: f.setup)
        let name = RenewalLedger.name(for: f.owner.uid)
        let journal = f.folder.appending(path: name)
        let earlierBytes = try f.vault.open(name)
        let original = try Data(contentsOf: journal)
        // A marker that is neither the current nor the previous one is refused outright.
        XCTAssertEqual(chmod(f.lock.path, 0o640), 0)
        let oldFD = Darwin.open(f.lock.path, O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        guard oldFD >= 0 else { return XCTFail("Legacy fixture could not open the original lock") }
        defer { Darwin.close(oldFD) }

        // The earlier writer validates the pinned inode and mode, but never reads a marker payload.
        func legacyWrite() -> Bool {
            func legacyLockIsCurrent() -> Bool {
                var openFile = stat(), namedFile = stat()
                return fstat(oldFD, &openFile) == 0 && lstat(f.lock.path, &namedFile) == 0
                    && [openFile, namedFile].allSatisfy {
                        $0.st_dev == f.lock.identity.device && $0.st_ino == f.lock.identity.inode
                            && $0.st_uid == geteuid() && $0.st_nlink == 1
                            && ($0.st_mode & S_IFMT) == S_IFREG && ($0.st_mode & 0o7777) == 0o600
                    }
            }
            guard legacyLockIsCurrent(), flock(oldFD, LOCK_EX | LOCK_NB) == 0 else { return false }
            defer { flock(oldFD, LOCK_UN) }
            return legacyLockIsCurrent() && f.vault.write(name, earlierBytes)
        }

        let reads = f.world.withLock { $0.verificationReads }
        XCTAssertEqual(f.controller.withdrawOutcome(request), .unavailable)
        XCTAssertEqual(f.world.withLock { $0.verificationReads }, reads)
        XCTAssertEqual(f.events, [])
        XCTAssertEqual(try Data(contentsOf: journal), original)
        XCTAssertEqual(try f.protected(f.owner), .stable(enrolled))
        XCTAssertEqual(fchmod(oldFD, 0o600), 0)
        XCTAssertTrue(legacyWrite())
        let legacy = try Data(contentsOf: journal)
        XCTAssertNotEqual(legacy, original)

        // The first current writer migrates the previous marker on the same inode; the old one is then refused.
        XCTAssertEqual(f.controller.withdrawOutcome(request),
                       .entered(.committed(.init(owner: f.owner, operation: request.operation.operation, phase: .withdrawn))))
        let migrated = try Data(contentsOf: journal)
        XCTAssertFalse(legacyWrite(), "Even a retained descriptor must pass the old mode check")
        XCTAssertEqual(try Data(contentsOf: journal), migrated)
    }

    func testLegacyModeLockIsMigratedByCurrentWriterAndThenRefusesOldWriter() throws {
        let f = try TransitionFixture()
        defer { f.remove() }
        let enrolled = try f.enroll(f.owner)
        let request = f.withdrawal(f.request(after: enrolled, revision: 1), setup: f.setup)
        // A lock left by the previous build: 0600, no new marker.
        XCTAssertEqual(chmod(f.lock.path, 0o600), 0)
        let oldFD = Darwin.open(f.lock.path, O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        guard oldFD >= 0 else { return XCTFail("Legacy fixture could not open the original lock") }
        defer { Darwin.close(oldFD) }
        func legacyAccepts() -> Bool {
            var openFile = stat(), namedFile = stat()
            return fstat(oldFD, &openFile) == 0 && lstat(f.lock.path, &namedFile) == 0
                && [openFile, namedFile].allSatisfy {
                    $0.st_dev == f.lock.identity.device && $0.st_ino == f.lock.identity.inode
                        && $0.st_uid == geteuid() && $0.st_nlink == 1
                        && ($0.st_mode & S_IFMT) == S_IFREG && ($0.st_mode & 0o7777) == 0o600
                }
        }
        XCTAssertTrue(legacyAccepts())
        XCTAssertEqual(f.controller.withdrawOutcome(request),
                       .entered(.committed(.init(owner: f.owner, operation: request.operation.operation, phase: .withdrawn))))
        var info = stat()
        XCTAssertEqual(stat(f.lock.path, &info), 0)
        XCTAssertEqual(info.st_mode & 0o7777, 0o400)
        XCTAssertEqual(info.st_ino, f.lock.identity.inode)
        XCTAssertFalse(legacyAccepts(), "The earlier writer must be refused once the lock is migrated")
    }

    func testEmptyRenewalSlotRevisionAdvancesAcrossSubprocessFillAndClear() throws {
        let selector = "UnbraidTests.StagingTests/testEmptyRenewalSlotRevisionAdvancesAcrossSubprocessFillAndClear"
        let fixtureVariable = "UNBRAID_TEST_SLOT_WORKER_FOLDER"
        let key = SymmetricKey(data: Data(repeating: 0x37, count: 32))
        let decoder = JSONDecoder()
        let encoder = JSONEncoder()
        if let path = ProcessInfo.processInfo.environment[fixtureVariable] {
            let folder = URL(fileURLWithPath: path, isDirectory: true)
            let f = try PersistentSlotFixture(sequence: .max - 2, folder: folder, key: key)
            let base = f.base
            let request = try f.withdraw(base.owner)
            let slot = f.slot
            func publishPin(_ name: String) throws {
                guard case .stable(let pin)? = f.pin.withLock({ $0 }) else { throw Fail("Test pin is not stable") }
                try encoder.encode(pin).write(to: folder.appending(path: name), options: .atomic)
            }
            try publishPin("initial-pin")
            XCTAssertEqual(FileHandle.standardInput.readData(ofLength: 1), Data([1]))
            // The subprocess uses a separate key for the slot and the owner journal.
            let controller = base.makeController(slot: slot)
            let committed = RenewalTransitions.Receipt(owner: base.owner, operation: request.operation, phase: .active)
            guard controller.activate(request, setup: base.setup, replacement: base.bytes) == .committed(committed) else {
                return XCTFail("Could not fill the shared slot")
            }
            let filled = try XCTUnwrap(slot.read())
            XCTAssertEqual(f.version.sequence, .max - 2)
            XCTAssertEqual(filled.version, .init(epoch: f.version.epoch, sequence: .max - 1))
            XCTAssertEqual(filled.stamp?.owner, base.owner)
            let eligibility = base.world.withLock { $0.eligibility }
            let eligible: RenewalTransitions.EligibilityCheck = {
                $0.authenticatedOwner == base.owner && $0.engine == .idle && $0.onDemandSuspended
                    && $0.setup == base.setup && $0.eligibilityVersion == eligibility
            }
            XCTAssertEqual(slot.clear(expected: filled, eligible: eligible), .entered(.cleared))
            XCTAssertEqual(slot.clear(expected: filled, eligible: eligible), .entered(.refused))
            try publishPin("final-pin")
            return
        }

        let folder = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        let child = Process()
        let input = Pipe()
        let exited = DispatchSemaphore(value: 0)
        child.terminationHandler = { _ in exited.signal() }
        child.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
        child.arguments = ["xctest", "-XCTest", selector, Bundle(for: Self.self).bundleURL.path]
        child.environment = [fixtureVariable: folder.path]
        child.standardInput = input
        child.standardOutput = FileHandle.nullDevice
        child.standardError = FileHandle.nullDevice
        try child.run()
        defer {
            if child.isRunning { child.terminate(); child.waitUntilExit() }
            try? FileManager.default.removeItem(at: folder)
        }

        let initialPinURL = folder.appending(path: "initial-pin")
        let deadline = DispatchTime.now() + .seconds(15)
        while !FileManager.default.fileExists(atPath: initialPinURL.path), child.isRunning, DispatchTime.now() < deadline {
            Thread.sleep(forTimeInterval: 0.01)
        }
        let initialPin = try decoder.decode(RenewalSealSlot.Pin.self, from: Data(contentsOf: initialPinURL))
        let lockPath = folder.appending(path: RenewalLockIdentity.name).path
        let fd = Darwin.open(lockPath, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)
        guard fd >= 0 else { return XCTFail("Could not keep a reference to the shared lock inode") }
        defer { Darwin.close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0 else { return XCTFail("Could not pin the shared lock inode") }
        let vault = Sealed(dir: folder, key: { key })
        let ledger = RenewalLedger(vault: vault, lockIdentity: .init(device: info.st_dev, inode: info.st_ino),
                                   readAnchor: { _ in .missing })
        let finalPinURL = folder.appending(path: "final-pin")
        let slot = RenewalSealSlot(ledger: ledger, readPin: {
            if let bytes = try? Data(contentsOf: finalPinURL) {
                return (try? JSONDecoder().decode(RenewalSealSlot.Pin.self, from: bytes)).map { .stable($0) }
            }
            return .stable(initialPin)
        }, compareAndAdvance: { _, _, _ in
            XCTFail("The parent only reads")
            return false
        })
        let before = try XCTUnwrap(slot.read())
        XCTAssertEqual(before.seal, .missing)
        XCTAssertEqual(before.version, initialPin.version)
        XCTAssertEqual(initialPin.version.sequence, .max - 2)
        try input.fileHandleForWriting.write(contentsOf: Data([1]))
        try input.fileHandleForWriting.close()
        guard exited.wait(timeout: .now() + .seconds(15)) == .success else {
            return XCTFail("Slot writer did not exit after the parent read")
        }
        XCTAssertEqual(child.terminationStatus, 0)
        let after = try XCTUnwrap(slot.read())
        XCTAssertEqual(after.seal, .missing)
        XCTAssertNil(after.bytes)
        XCTAssertEqual(after.version, .init(epoch: initialPin.version.epoch, sequence: .max))
        XCTAssertNil(after.version.successor)
        let stale = RenewalSealSlot(ledger: ledger, readPin: { .stable(initialPin) },
                                    compareAndAdvance: { _, _, _ in false })
        XCTAssertNil(stale.read())
    }

    func testPersistentRenewalSlotBindsBothOwnersToOneProtectedPin() throws {
        let f = try PersistentSlotFixture()
        let base = f.base
        defer { base.remove() }
        let earlier = try base.enroll(base.owner)
        let oldBytes = try Data(contentsOf: f.url)
        let originalPin = f.pin.withLock { $0 }
        let second = try f.withdraw(base.other)
        let wanted = RenewalTransitions.Receipt(owner: base.other, operation: second.operation, phase: .active)
        XCTAssertEqual(base.makeController(slot: f.slot).activate(second, setup: base.setup, replacement: base.bytes),
                       .committed(wanted))

        let settled = try XCTUnwrap(f.slot.read()) // A new adapter opens the persisted slot.
        XCTAssertEqual(settled.version, f.version.successor)
        XCTAssertEqual(settled.stamp?.owner, base.other)
        XCTAssertEqual(settled.bytes, base.bytes)
        XCTAssertNotEqual(f.pin.withLock { $0 }, originalPin)
        XCTAssertEqual(base.makeController(slot: f.slot).activate(second, setup: base.setup, replacement: base.bytes),
                       .reconciled(wanted))

        base.world.withLock { $0.owner = base.owner }
        let first = base.request(after: earlier, revision: 1)
        let staleRequest = base.withdrawal(first, setup: base.setup)
        let latestPin = f.pin.withLock { $0 }
        let latestBytes = try Data(contentsOf: f.url)
        try oldBytes.write(to: f.url, options: .atomic) // Authentic historical ciphertext; current global pin survives.
        base.resetEvents()
        XCTAssertNil(f.slot.read())
        XCTAssertEqual(base.makeController(slot: f.slot).withdraw(staleRequest), .refused)
        XCTAssertEqual(base.world.withLock { $0.events }, [])
        XCTAssertEqual(try base.protected(base.owner), .stable(earlier))
        XCTAssertEqual(f.pin.withLock { $0 }, latestPin)
        XCTAssertEqual(try Data(contentsOf: f.url), oldBytes)
        try latestBytes.write(to: f.url, options: .atomic)
        XCTAssertEqual(f.slot.read(), settled)
    }

    func testPersistentRenewalSlotAdvancesOccupiedSameOwnerOnce() throws {
        let f = try PersistentSlotFixture()
        let base = f.base
        defer { base.remove() }
        let first = try f.withdraw(base.owner)
        let controller = base.makeController(slot: f.slot)
        XCTAssertEqual(controller.activate(first, setup: base.setup, replacement: base.bytes),
                       .committed(.init(owner: base.owner, operation: first.operation, phase: .active)))
        let occupied = try XCTUnwrap(f.slot.read())
        XCTAssertEqual(occupied.version, f.version.successor)
        let previous = try XCTUnwrap(occupied.stamp)
        let withdrawal = base.request(after: try base.anchor(base.owner), generation: 2, revision: 3, priorSeal: previous)
        let proof = RenewalLedger.WithdrawalProof(sealSlot: occupied.version, eligibility: base.world.withLock { $0.eligibility })
        XCTAssertEqual(controller.withdraw(.init(operation: withdrawal, setup: base.setup, proof: proof)),
                       .committed(.init(owner: base.owner, operation: withdrawal.operation, phase: .withdrawn)))

        let second = base.request(after: try base.anchor(base.owner), generation: 2, revision: 4, priorSeal: previous)
        let nextBytes = base.bytes + Data([1])
        let receipt = RenewalTransitions.Receipt(owner: base.owner, operation: second.operation, phase: .active)
        XCTAssertEqual(controller.activate(second, setup: base.setup, replacement: nextBytes), .committed(receipt))
        let updated = try XCTUnwrap(f.slot.read())
        XCTAssertEqual(updated.version, occupied.version.successor)
        XCTAssertEqual(updated.stamp, .init(owner: base.owner, operation: second.operation, setup: base.setup, bytes: nextBytes))
        let installed = try Data(contentsOf: f.url)
        base.resetEvents()
        XCTAssertEqual(controller.activate(first, setup: base.setup, replacement: base.bytes), .refused)
        XCTAssertEqual(controller.activate(second, setup: base.setup, replacement: nextBytes), .reconciled(receipt))
        XCTAssertFalse(base.world.withLock { $0.events.contains(.seal) })
        XCTAssertEqual(try Data(contentsOf: f.url), installed)

        let outsider = base.request(after: try base.enroll(base.other), revision: 1, priorSeal: updated.stamp)
        base.world.withLock { $0.owner = base.other }
        let foreignProof = RenewalLedger.WithdrawalProof(sealSlot: updated.version, eligibility: base.world.withLock { $0.eligibility })
        XCTAssertEqual(controller.withdraw(.init(operation: outsider, setup: base.setup, proof: foreignProof)), .refused)
        XCTAssertEqual(base.world.withLock { $0.events }, [])
        XCTAssertEqual(f.slot.read(), updated)
        XCTAssertEqual(try Data(contentsOf: f.url), installed)
    }

    func testPersistentRenewalSlotNeedsDurableVerifiedWrite() throws {
        enum Fault: CaseIterable { case beforePin, lostPendingReply, beforeWrite, sync, readback, beforeStablePin, lostStableReply }
        for fault in Fault.allCases {
            let f = try PersistentSlotFixture()
            let base = f.base
            defer { base.remove() }
            let request = try f.withdraw(base.owner)
            let priorBytes = try Data(contentsOf: f.url)
            let priorPin = f.pin.withLock { $0 }
            switch fault {
            case .beforePin: f.inject(.pendingBefore)
            case .lostPendingReply: f.inject(.pendingAfter)
            case .beforeWrite: f.inject(.beforeWrite)
            case .sync: f.inject(nil); base.resetEvents(.journalSync)
            case .readback: f.inject(.readback)
            case .beforeStablePin: f.inject(.stableBefore)
            case .lostStableReply: f.inject(.stableAfter)
            }
            XCTAssertEqual(base.makeController(slot: f.slot).activate(request, setup: base.setup, replacement: base.bytes),
                           .uncertain)
            let written = try Data(contentsOf: f.url)
            switch fault {
            case .beforePin:
                XCTAssertEqual(written, priorBytes)
                XCTAssertEqual(f.pin.withLock { $0 }, priorPin)
                XCTAssertEqual(f.slot.read()?.version, f.version)
            case .lostPendingReply, .beforeWrite:
                XCTAssertEqual(written, priorBytes)
                XCTAssertNil(f.slot.read())
            case .sync, .readback, .beforeStablePin:
                XCTAssertNotEqual(written, priorBytes)
                XCTAssertNil(f.slot.read())
            case .lostStableReply:
                XCTAssertNotEqual(written, priorBytes)
                XCTAssertEqual(f.slot.read()?.version, f.version.successor)
            }

            let target = RenewalLedger.SealStamp(owner: base.owner, operation: request.operation,
                                                   setup: base.setup, bytes: base.bytes)
            let nextVersion = try XCTUnwrap(f.version.successor)
            let planned = try RenewalSealSlot.Envelope(format: 1, version: nextVersion, stamp: target,
                                                       bytes: base.bytes).encoded()
            let targetPin = RenewalSealSlot.Pin(nextVersion, bytes: planned)
            if fault == .beforePin || fault == .lostPendingReply || fault == .beforeWrite {
                XCTAssertEqual(f.syncCalls.withLock { $0 }, 0)
            } else {
                XCTAssertEqual(f.syncCalls.withLock { $0 }, 2) // Sealed.write and explicit confirmation.
            }
            f.inject(nil)
            if fault == .sync || fault == .readback || fault == .beforeStablePin {
                guard case .pending(let predecessor, let pendingTarget)? = f.pin.withLock({ $0 }) else {
                    return XCTFail("Expected pending exact pins")
                }
                XCTAssertEqual(priorPin, .stable(predecessor))
                XCTAssertEqual(pendingTarget, targetPin)
                XCTAssertEqual(try f.vault.open(RenewalSealSlot.name), planned)
            }
            base.resetEvents()
            let replay = base.makeController(slot: f.slot).activate(request, setup: base.setup, replacement: base.bytes)
            if fault == .lostStableReply {
                XCTAssertEqual(replay, .reconciled(.init(owner: base.owner, operation: request.operation, phase: .active)))
                XCTAssertFalse(base.world.withLock { $0.events.contains(.seal) })
            } else {
                XCTAssertEqual(replay, .uncertain)
                XCTAssertEqual(base.world.withLock { $0.events }, [])
            }
            XCTAssertEqual(try Data(contentsOf: f.url), written)
        }
    }

    func testInterruptedSlotReconciliationConfirmsInstalledTargetOnly() throws {
        for occupied in [false, true] {
            let f = try PersistentSlotFixture(usesJournalVault: true)
            let base = f.base
            defer { base.remove() }
            let first = try f.withdraw(base.owner)
            let controller = base.makeController(slot: f.slot, bindSlot: true)
            var request = first
            if occupied {
                XCTAssertEqual(controller.activate(first, setup: base.setup, replacement: base.bytes),
                               .committed(.init(owner: base.owner, operation: first.operation, phase: .active)))
                let current = try XCTUnwrap(f.slot.read())
                let withdrawal = base.request(after: try base.anchor(base.owner), generation: 2, revision: 3, priorSeal: current.stamp)
                let proof = RenewalLedger.WithdrawalProof(sealSlot: current.version,
                                                         eligibility: base.world.withLock { $0.eligibility })
                XCTAssertEqual(controller.withdraw(.init(operation: withdrawal, setup: base.setup, proof: proof)),
                               .committed(.init(owner: base.owner, operation: withdrawal.operation, phase: .withdrawn)))
                request = base.request(after: try base.anchor(base.owner), generation: 2, revision: 4, priorSeal: current.stamp)
            }
            let priorPin = f.pin.withLock { $0 }
            let replacement = base.bytes + Data([1])
            let journal = base.folder.appending(path: RenewalLedger.name(for: base.owner.uid))
            let predecessor = try Data(contentsOf: journal)
            f.inject(.stableBefore)
            XCTAssertEqual(controller.activate(request, setup: base.setup, replacement: replacement), .uncertain)
            guard case .activating(let intent) = try base.protected(base.owner),
                  let change = intent.slotChange else { return XCTFail("Missing exact pin pair") }
            XCTAssertEqual(priorPin, .stable(change.prior))
            XCTAssertEqual(f.pin.withLock { $0 }, change.pending)
            let installed = try Data(contentsOf: f.url)
            f.inject(nil)
            base.resetEvents()
            XCTAssertEqual(controller.activate(request, setup: base.setup, replacement: replacement), .uncertain)
            let seal = try XCTUnwrap(intent.target.activeSeal)
            base.world.withLock { $0.seal = .verified(seal); $0.slot = change.target.version }
            XCTAssertEqual(base.controller.activate(request, setup: base.setup, replacement: replacement), .refused)
            XCTAssertEqual(base.events, [])

            try base.lock.isLocked {
                XCTAssertEqual(controller.reconcileInstalledSlot(request, setup: base.setup, replacement: replacement), .refused)
                XCTAssertEqual(base.events, [])
                XCTAssertEqual(f.pin.withLock { $0 }, change.pending)
            }
            let resumed = base.makeController(slot: f.slot, bindSlot: true)
            XCTAssertEqual(resumed.reconcileInstalledSlot(request, setup: base.setup, replacement: replacement), .confirmed)
            XCTAssertEqual(base.events, [.sync])
            XCTAssertEqual(f.pin.withLock { $0 }, .stable(change.target))
            XCTAssertEqual(try Data(contentsOf: f.url), installed)
            XCTAssertEqual(try Data(contentsOf: journal), predecessor)
            XCTAssertEqual(try base.protected(base.owner), .activating(intent))
            let attempt = RenewalLedger.SealedAttempt(nonce: UUID(), eligibility: base.world.withLock { $0.eligibility },
                                                       slot: change.target.version, seal: seal)
            XCTAssertEqual(f.slot.consumeSealedAttempt(attempt, bytes: replacement) { _ in
                XCTFail("Confirmed slot cannot bypass the pending owner journal")
                return true
            }, .refused)
            XCTAssertEqual(resumed.reconcileInstalledSlot(request, setup: base.setup, replacement: replacement), .refused)
            XCTAssertEqual(base.events, [.sync])
            XCTAssertEqual(resumed.activate(request, setup: base.setup, replacement: replacement),
                           .reconciled(.init(owner: base.owner, operation: request.operation, phase: .active)))
            XCTAssertEqual(try Data(contentsOf: f.url), installed)
        }
    }

    func testBoundSlotActivationRefusesOwnerChangeBeforeIntent() throws {
        // The first read begins planning. The third begins the final check. Both precede the owner intent.
        for changeAtRead in [1, 3] {
            let f = try PersistentSlotFixture(usesJournalVault: true)
            let base = f.base
            defer { base.remove() }
            let request = try f.withdraw(base.owner)
            let controller = base.makeController(slot: f.slot, bindSlot: true)
            let originalPin = f.pin.withLock { $0 }
            let originalSlot = try Data(contentsOf: f.url)
            let journal = base.folder.appending(path: RenewalLedger.name(for: base.owner.uid))
            let originalJournal = try Data(contentsOf: journal)
            let reads = Mutex(0)
            f.onPinRead.withLock { $0 = {
                let change = reads.withLock { count in count += 1; return count == changeAtRead }
                if change { base.world.withLock { $0.owner = base.other } }
            } }
            base.resetEvents()

            XCTAssertEqual(controller.activate(request, setup: base.setup, replacement: base.bytes), .refused)
            XCTAssertEqual(base.world.withLock { $0.owner }, base.other, "Scope changed on pin read \(changeAtRead)")
            XCTAssertEqual(try base.protected(base.owner), .withdrawnClean(request.expected))
            XCTAssertEqual(f.pin.withLock { $0 }, originalPin)
            XCTAssertEqual(try Data(contentsOf: f.url), originalSlot)
            XCTAssertEqual(try Data(contentsOf: journal), originalJournal)
            XCTAssertEqual(base.events, [])
        }
    }

    func testInterruptedSlotReconciliationRefusesEveryUnprovenInput() throws {
        enum Fault: CaseIterable {
            case priorBytes, priorPin, targetPin, priorSeal, replacement, owner, paused, demand, eligibility, stages, journal
            case lateSetup, lateOwner
        }
        for fault in Fault.allCases {
            let f = try PersistentSlotFixture(usesJournalVault: true)
            let base = f.base
            defer { base.remove() }
            let request = try f.withdraw(base.owner)
            let controller = base.makeController(slot: f.slot, bindSlot: true)
            f.inject(fault == .priorBytes ? .pendingAfter : .stableBefore)
            XCTAssertEqual(controller.activate(request, setup: base.setup, replacement: base.bytes), .uncertain)
            guard case .activating(let intent) = try base.protected(base.owner),
                  let change = intent.slotChange else { return XCTFail("Missing exact pin pair") }
            f.inject(nil)
            var attempt = request
            var bytes = base.bytes
            let journal = base.folder.appending(path: RenewalLedger.name(for: base.owner.uid))
            switch fault {
            case .priorBytes, .lateSetup: break
            case .priorPin: f.pin.withLock { $0 = .pending(prior: .init(change.prior.version, bytes: Data([1])), target: change.target) }
            case .targetPin: f.pin.withLock { $0 = .pending(prior: change.prior, target: .init(change.target.version, bytes: Data([1]))) }
            case .priorSeal: attempt = .init(owner: request.owner, expected: request.expected, operation: request.operation,
                                             priorSeal: base.foreignSeal)
            case .replacement: bytes.append(1)
            case .owner: base.world.withLock { $0.owner = .init(uid: base.owner.uid, incarnation: UUID()) }
            case .paused: base.world.withLock { $0.engine = .paused }
            case .demand: base.world.withLock { $0.onDemand = false }
            case .eligibility: base.world.withLock { $0.engine = .live; $0.engine = .idle }
            case .stages: base.world.withLock { $0.invalidated.removeAll() }
            case .journal: try FileManager.default.removeItem(at: journal)
            case .lateOwner:
                f.onPinRead.withLock { $0 = {
                    base.world.withLock { if $0.events.contains(.sync) { $0.owner = base.other } }
                } }
            }
            let pin = f.pin.withLock { $0 }
            let ciphertext = try Data(contentsOf: f.url)
            let predecessor = try? Data(contentsOf: journal)
            base.resetEvents(fault == .lateSetup ? .setupDuringJournal : nil)
            let driftAfterSync = fault == .lateSetup || fault == .lateOwner
            XCTAssertEqual(controller.reconcileInstalledSlot(attempt, setup: base.setup, replacement: bytes),
                           driftAfterSync ? .uncertain : .refused, "\(fault)")
            XCTAssertEqual(base.events, driftAfterSync ? [.sync] : [], "\(fault)")
            XCTAssertEqual(f.pin.withLock { $0 }, pin)
            XCTAssertEqual(try Data(contentsOf: f.url), ciphertext)
            XCTAssertEqual(try? Data(contentsOf: journal), predecessor)
            XCTAssertEqual(try base.protected(base.owner), .activating(intent))
        }
    }

    func testInterruptedSlotReconciliationKeepsUncertainSyncAndPinRepliesDistinct() throws {
        enum Failure: CaseIterable { case sync, beforeStable, lostStableReply }
        for failure in Failure.allCases {
            let f = try PersistentSlotFixture(usesJournalVault: true)
            let base = f.base
            defer { base.remove() }
            let request = try f.withdraw(base.owner)
            let controller = base.makeController(slot: f.slot, bindSlot: true)
            f.inject(.stableBefore)
            XCTAssertEqual(controller.activate(request, setup: base.setup, replacement: base.bytes), .uncertain)
            guard case .activating(let intent) = try base.protected(base.owner),
                  let change = intent.slotChange else { return XCTFail("Missing exact pin pair") }
            let installed = try Data(contentsOf: f.url)
            let journal = base.folder.appending(path: RenewalLedger.name(for: base.owner.uid))
            let predecessor = try Data(contentsOf: journal)
            switch failure {
            case .sync: f.inject(nil)
            case .beforeStable: f.inject(.stableBefore)
            case .lostStableReply: f.inject(.stableAfter)
            }
            base.resetEvents(failure == .sync ? .journalSync : nil)

            XCTAssertEqual(controller.reconcileInstalledSlot(request, setup: base.setup, replacement: base.bytes), .uncertain)
            XCTAssertEqual(base.events, [.sync])
            XCTAssertEqual(f.pin.withLock { $0 }, failure == .lostStableReply ? .stable(change.target) : change.pending)
            XCTAssertEqual(try Data(contentsOf: f.url), installed)
            XCTAssertEqual(try Data(contentsOf: journal), predecessor)
            XCTAssertEqual(try base.protected(base.owner), .activating(intent))

            f.inject(nil)
            base.resetEvents()
            if failure == .lostStableReply {
                XCTAssertEqual(controller.reconcileInstalledSlot(request, setup: base.setup, replacement: base.bytes), .refused)
                XCTAssertEqual(base.events, [])
            } else {
                XCTAssertEqual(controller.activate(request, setup: base.setup, replacement: base.bytes), .uncertain)
                XCTAssertEqual(base.events, [])
                XCTAssertEqual(controller.reconcileInstalledSlot(request, setup: base.setup, replacement: base.bytes), .confirmed)
                XCTAssertEqual(base.events, [.sync])
            }
            XCTAssertEqual(try Data(contentsOf: journal), predecessor)
            XCTAssertEqual(controller.activate(request, setup: base.setup, replacement: base.bytes),
                           .reconciled(.init(owner: base.owner, operation: request.operation, phase: .active)))
            XCTAssertEqual(try Data(contentsOf: f.url), installed)
        }
    }

    func testDecodedIntentWithInconsistentPinPairIsRejected() throws {
        let f = try PersistentSlotFixture(usesJournalVault: true)
        let base = f.base
        defer { base.remove() }
        let request = try f.withdraw(base.owner)
        let controller = base.makeController(slot: f.slot, bindSlot: true)
        f.inject(.stableBefore)
        XCTAssertEqual(controller.activate(request, setup: base.setup, replacement: base.bytes), .uncertain)
        guard case .activating(let intent) = try base.protected(base.owner),
              let change = intent.slotChange else { return XCTFail("Missing exact pin pair") }
        let encoded = try JSONEncoder().encode(intent)
        let url = base.folder.appending(path: "protected-intent-fixture.json")
        try encoded.write(to: url)
        XCTAssertEqual(try JSONDecoder().decode(RenewalLedger.ActivationIntent.self, from: Data(contentsOf: url)), intent)
        let original = try XCTUnwrap(JSONSerialization.jsonObject(with: encoded) as? [String: Any])
        let originalChange = try XCTUnwrap(original["slotChange"] as? [String: Any])
        for field in ["version", "digest"] {
            for side in ["prior", "target"] {
                var object = original
                var pair = originalChange
                var pin = try XCTUnwrap(pair[side] as? [String: Any])
                if field == "version" {
                    pin[field] = try JSONSerialization.jsonObject(with: JSONEncoder().encode(f.version))
                    if side == "prior" {
                        pin[field] = try JSONSerialization.jsonObject(with: JSONEncoder().encode(change.target.version))
                    }
                } else {
                    pin[field] = Data(repeating: 0, count: 32).base64EncodedString()
                }
                pair[side] = pin
                object["slotChange"] = pair
                try JSONSerialization.data(withJSONObject: object).write(to: url)
                XCTAssertThrowsError(try JSONDecoder().decode(RenewalLedger.ActivationIntent.self, from: Data(contentsOf: url)),
                                     "\(side) \(field)")
            }
        }

        f.inject(.stableAfter)
        base.resetEvents()
        XCTAssertEqual(controller.reconcileInstalledSlot(request, setup: base.setup, replacement: base.bytes), .uncertain)
        let wrongPair = RenewalSealSlot.Change(
            prior: change.prior, target: .init(change.target.version, bytes: Data([0])))
        let inconsistent = RenewalLedger.ActivationIntent(predecessor: intent.predecessor, target: intent.target,
            targetBytes: intent.targetBytes, binding: intent.binding, slotChange: wrongPair)
        base.world.withLock { $0.anchors[base.owner.uid] = .activating(inconsistent) }
        base.resetEvents()
        XCTAssertEqual(controller.activate(request, setup: base.setup, replacement: base.bytes), .uncertain)
        XCTAssertEqual(controller.reconcileInstalledSlot(request, setup: base.setup, replacement: base.bytes), .refused)
        XCTAssertEqual(base.events, [])
    }

    func testDecodedIntentWithOnlyCorruptedChecksumIsRejected() throws {
        let f = try PersistentSlotFixture(usesJournalVault: true)
        let base = f.base
        defer { base.remove() }
        let request = try f.withdraw(base.owner)
        f.inject(.stableBefore)
        let controller = base.makeController(slot: f.slot, bindSlot: true)
        XCTAssertEqual(controller.activate(request, setup: base.setup, replacement: base.bytes), .uncertain)
        guard case .activating(let intent) = try base.protected(base.owner) else {
            return XCTFail("Missing activation intent")
        }
        let encoded = try JSONEncoder().encode(intent)
        XCTAssertEqual(try JSONDecoder().decode(RenewalLedger.ActivationIntent.self, from: encoded), intent)
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: encoded) as? [String: Any])
        let checksum = try XCTUnwrap(object["slotChangeDigest"] as? String)
        var damaged = try XCTUnwrap(Data(base64Encoded: checksum))
        XCTAssertEqual(damaged.count, 32)
        damaged[damaged.startIndex] ^= 1
        object["slotChangeDigest"] = damaged.base64EncodedString()
        let corrupted = try JSONSerialization.data(withJSONObject: object)
        XCTAssertThrowsError(try JSONDecoder().decode(RenewalLedger.ActivationIntent.self, from: corrupted))
    }

    func testRecoveryRejectsForgedPredecessorDigestEvenWithRecomputedChecksum() throws {
        for cut in [PersistentSlotFixture.Cut.stableAfter, nil] {
            let f = try PersistentSlotFixture(usesJournalVault: true)
            let base = f.base
            defer { base.remove() }
            let request = try f.withdraw(base.owner)
            let controller = base.makeController(slot: f.slot, bindSlot: true)
            f.inject(cut)
            base.resetEvents(cut == nil ? .anchorBefore : nil)
            XCTAssertEqual(controller.activate(request, setup: base.setup, replacement: base.bytes), .uncertain)
            guard case .activating(let intent) = try base.protected(base.owner),
                  let change = intent.slotChange else { return XCTFail("Missing interrupted intent") }
            let forgedPrior = RenewalSealSlot.Pin(change.prior.version, bytes: Data([0]))
            var object = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(intent)) as? [String: Any])
            var pair = try XCTUnwrap(object["slotChange"] as? [String: Any])
            pair["prior"] = try JSONSerialization.jsonObject(with: JSONEncoder().encode(forgedPrior))
            object["slotChange"] = pair
            object["slotChangeDigest"] = RenewalLedger.digest(intent.binding.journalDigest + forgedPrior.digest
                + change.target.digest).base64EncodedString()
            let encoded = try JSONSerialization.data(withJSONObject: object)
            let decoder = JSONDecoder()
            XCTAssertThrowsError(try decoder.decode(RenewalLedger.ActivationIntent.self, from: encoded))
            let forged = (try? decoder.decode(RenewalLedger.ActivationIntent.self, from: encoded))
                ?? RenewalLedger.ActivationIntent(predecessor: intent.predecessor, target: intent.target,
                    targetBytes: intent.targetBytes, binding: intent.binding,
                    slotChange: .init(prior: forgedPrior, target: change.target))

            let journal = base.folder.appending(path: RenewalLedger.name(for: base.owner.uid))
            let originalJournal = try Data(contentsOf: journal)
            base.world.withLock { $0.anchors[base.owner.uid] = .activating(forged) }
            base.resetEvents()
            XCTAssertEqual(controller.activate(request, setup: base.setup, replacement: base.bytes), .uncertain)
            XCTAssertEqual(base.events, [])
            XCTAssertEqual(try Data(contentsOf: journal), originalJournal)
            XCTAssertEqual(try base.protected(base.owner), .activating(forged))
            XCTAssertEqual(f.pin.withLock { $0 }, .stable(change.target))
        }
    }

    func testExplicitConfirmationRejectsForgedPairWhileValidPendingPairCanConfirm() throws {
        let f = try PersistentSlotFixture(usesJournalVault: true)
        let base = f.base
        defer { base.remove() }
        let request = try f.withdraw(base.owner)
        let controller = base.makeController(slot: f.slot, bindSlot: true)
        f.inject(.stableBefore)
        XCTAssertEqual(controller.activate(request, setup: base.setup, replacement: base.bytes), .uncertain)
        guard case .activating(let intent) = try base.protected(base.owner),
              let change = intent.slotChange else { return XCTFail("Missing interrupted intent") }
        let forgedPair = RenewalSealSlot.Change(prior: .init(change.prior.version, bytes: Data([0])), target: change.target)
        let forged = RenewalLedger.ActivationIntent(predecessor: intent.predecessor, target: intent.target,
            targetBytes: intent.targetBytes, binding: intent.binding, slotChange: forgedPair)
        let journal = base.folder.appending(path: RenewalLedger.name(for: base.owner.uid))
        let originalJournal = try Data(contentsOf: journal)
        let installed = try Data(contentsOf: f.url)
        f.inject(nil)
        f.pin.withLock { $0 = forgedPair.pending }
        base.world.withLock { $0.anchors[base.owner.uid] = .activating(forged) }
        base.resetEvents()
        XCTAssertEqual(controller.reconcileInstalledSlot(request, setup: base.setup, replacement: base.bytes), .refused)
        XCTAssertEqual(base.events, [])
        XCTAssertEqual(f.pin.withLock { $0 }, forgedPair.pending)
        XCTAssertEqual(try base.protected(base.owner), .activating(forged))

        f.pin.withLock { $0 = change.pending }
        base.world.withLock { $0.anchors[base.owner.uid] = .activating(intent) }
        base.resetEvents()
        XCTAssertEqual(controller.reconcileInstalledSlot(request, setup: base.setup, replacement: base.bytes), .confirmed)
        XCTAssertEqual(base.events, [.sync])
        XCTAssertEqual(f.pin.withLock { $0 }, .stable(change.target))
        XCTAssertEqual(try base.protected(base.owner), .activating(intent))
        XCTAssertEqual(try Data(contentsOf: journal), originalJournal)
        XCTAssertEqual(try Data(contentsOf: f.url), installed)
    }

    func testOwnerSwitchInsideCommitLockLeavesStablePinAndFinalAnchorUncommitted() throws {
        enum Commit: CaseIterable { case install, confirm, finalAnchor }
        for commit in Commit.allCases {
            let f = try PersistentSlotFixture(usesJournalVault: true)
            let base = f.base
            defer { base.remove() }
            let request = try f.withdraw(base.owner)
            let controller = base.makeController(slot: f.slot, bindSlot: true)
            let eligibility = base.world.withLock { $0.eligibility }
            let journal = base.folder.appending(path: RenewalLedger.name(for: base.owner.uid))
            let originalJournal = try Data(contentsOf: journal)
            if commit == .confirm {
                f.inject(.stableBefore)
                XCTAssertEqual(controller.activate(request, setup: base.setup, replacement: base.bytes), .uncertain)
                f.inject(nil)
            }
            base.resetEvents(commit == .finalAnchor ? .ownerSwitchAtFinalAnchor : .ownerSwitchAtStablePin)
            if commit == .confirm {
                XCTAssertEqual(controller.reconcileInstalledSlot(request, setup: base.setup, replacement: base.bytes), .uncertain)
            } else {
                XCTAssertEqual(controller.activate(request, setup: base.setup, replacement: base.bytes), .uncertain)
            }

            XCTAssertEqual(base.world.withLock { $0.owner }, base.owner)
            XCTAssertNotEqual(base.world.withLock { $0.eligibility }, eligibility, "\(commit)")
            guard case .activating(let intent) = try base.protected(base.owner),
                  let change = intent.slotChange else { XCTFail("Owner record committed at \(commit)"); continue }
            if commit == .finalAnchor {
                XCTAssertEqual(f.pin.withLock { $0 }, .stable(change.target))
                XCTAssertEqual(try base.vault.open(RenewalLedger.name(for: base.owner.uid)), intent.targetBytes)
            } else {
                XCTAssertEqual(f.pin.withLock { $0 }, change.pending, "\(commit)")
                XCTAssertEqual(try Data(contentsOf: journal), originalJournal)
            }
        }
    }

    func testOwnerChangedDuringInstallLeavesBlockedStateWithExactResolution() throws {
        for ownerChanges in [false, true] {
            let f = try PersistentSlotFixture(usesJournalVault: true)
            let base = f.base
            defer { base.remove() }
            let request = try f.withdraw(base.owner)
            let controller = base.makeController(slot: f.slot, bindSlot: true)
            if ownerChanges {
                f.onPinRead.withLock { $0 = {
                    if case .pending? = f.pin.withLock({ $0 }) {
                        base.world.withLock { state in
                            if state.events.contains(.sync) { state.owner = base.other }
                        }
                    }
                } }
            } else {
                f.inject(.stableBefore)
            }
            base.resetEvents()
            XCTAssertEqual(controller.activate(request, setup: base.setup, replacement: base.bytes), .uncertain)
            f.onPinRead.withLock { $0 = nil }
            f.inject(nil)
            guard case .activating(let intent) = try base.protected(base.owner),
                  let change = intent.slotChange else { return XCTFail("Missing blocked intent") }
            XCTAssertEqual(f.pin.withLock { $0 }, change.pending)
            XCTAssertNil(f.slot.read())
            let installed = try Data(contentsOf: f.url)
            let journal = base.folder.appending(path: RenewalLedger.name(for: base.owner.uid))
            let predecessor = try Data(contentsOf: journal)
            base.resetEvents()
            XCTAssertEqual(controller.activate(request, setup: base.setup, replacement: base.bytes), .uncertain)
            XCTAssertEqual(controller.reconcileInstalledSlot(request, setup: base.setup, replacement: base.bytes + Data([1])),
                           .refused)
            XCTAssertEqual(controller.reconcileInstalledSlot(request, setup: base.setup, replacement: base.bytes),
                           ownerChanges ? .refused : .confirmed)
            XCTAssertEqual(base.events, ownerChanges ? [] : [.sync])
            XCTAssertEqual(f.pin.withLock { $0 }, ownerChanges ? change.pending : .stable(change.target))
            XCTAssertEqual(try base.protected(base.owner), .activating(intent))
            XCTAssertEqual(try Data(contentsOf: f.url), installed)
            XCTAssertEqual(try Data(contentsOf: journal), predecessor)
        }
    }

    func testOwnerChangedImmediatelyAfterConfirmationCannotReuseIntentAfterSwitchBack() throws {
        for explicitConfirmation in [false, true] {
            let f = try PersistentSlotFixture(usesJournalVault: true)
            let base = f.base
            defer { base.remove() }
            let request = try f.withdraw(base.owner)
            let controller = base.makeController(slot: f.slot, bindSlot: true)
            if explicitConfirmation {
                f.inject(.stableBefore)
                XCTAssertEqual(controller.activate(request, setup: base.setup, replacement: base.bytes), .uncertain)
                f.inject(nil)
            }
            let original = try Data(contentsOf: f.url)
            let initialEligibility = base.world.withLock { $0.eligibility }
            f.onPinRead.withLock { $0 = {
                switch (explicitConfirmation, f.pin.withLock({ $0 })) {
                case (false, .pending?), (true, .stable?): break
                default: return
                }
                base.world.withLock { state in
                    state.owner = base.other
                    state.owner = base.owner
                }
            } }
            base.resetEvents()
            if explicitConfirmation {
                XCTAssertEqual(controller.reconcileInstalledSlot(request, setup: base.setup, replacement: base.bytes), .uncertain)
            } else {
                XCTAssertEqual(controller.activate(request, setup: base.setup, replacement: base.bytes), .uncertain)
            }
            f.onPinRead.withLock { $0 = nil }
            XCTAssertEqual(base.world.withLock { $0.owner }, base.owner)
            XCTAssertNotEqual(base.world.withLock { $0.eligibility }, initialEligibility)
            guard case .activating(let intent) = try base.protected(base.owner),
                  let change = intent.slotChange else { return XCTFail("Missing blocked intent") }
            XCTAssertEqual(f.pin.withLock { $0 }, explicitConfirmation ? .stable(change.target) : change.pending)
            XCTAssertEqual(try Data(contentsOf: f.url), original)
            XCTAssertEqual(base.events, explicitConfirmation ? [.sync] : [.anchor])
            base.resetEvents()
            XCTAssertEqual(controller.activate(request, setup: base.setup, replacement: base.bytes), .uncertain)
            XCTAssertEqual(controller.reconcileInstalledSlot(request, setup: base.setup, replacement: base.bytes), .refused)
            XCTAssertEqual(base.events, [])
            XCTAssertEqual(try base.protected(base.owner), .activating(intent))
        }
    }

    func testVersionRolloverMidOperationKeepsAmbiguousBlocked() throws {
        // The last representable slot version cannot advance or roll into another epoch.
        // Meanwhile the eligibility epoch can change even when owner and sequence appear unchanged.
        enum Step: CaseIterable { case intent, pendingPin, slotSync, stablePin, ownerJournal, finalAnchor }
        func check(_ step: Step, changeEligibility: Bool) throws {
            let f = try PersistentSlotFixture(sequence: .max - 1, usesJournalVault: true)
            let base = f.base
            defer { base.remove() }
            let request = try f.withdraw(base.owner)
            let controller = base.makeController(slot: f.slot, bindSlot: true)
            let before = try Data(contentsOf: f.url)
            let priorPin = f.pin.withLock { $0 }
            let journalName = RenewalLedger.name(for: base.owner.uid)
            let journal = base.folder.appending(path: journalName)
            let withdrawnJournal = try Data(contentsOf: journal)
            switch step {
            case .intent: base.resetEvents(.activationAfter)
            case .pendingPin: f.inject(.pendingAfter); base.resetEvents()
            case .slotSync: base.resetEvents(.journalSync)
            case .stablePin: f.inject(.stableAfter); base.resetEvents()
            case .ownerJournal: base.resetEvents(.activationJournalSync)
            case .finalAnchor: base.resetEvents(.anchorBefore)
            }
            XCTAssertEqual(controller.activate(request, setup: base.setup, replacement: base.bytes), .uncertain, "\(step)")
            f.onPinRead.withLock { $0 = nil }
            f.inject(nil)
            guard case .activating(let intent) = try base.protected(base.owner),
                  let change = intent.slotChange else { return XCTFail("Missing blocked intent at \(step)") }
            XCTAssertEqual(change.target.version.sequence, .max)
            XCTAssertNil(change.target.version.successor)
            let installed = try Data(contentsOf: f.url)
            switch step {
            case .intent: XCTAssertEqual(f.pin.withLock { $0 }, priorPin); XCTAssertEqual(installed, before)
            case .pendingPin: XCTAssertEqual(f.pin.withLock { $0 }, change.pending); XCTAssertEqual(installed, before)
            case .slotSync: XCTAssertEqual(f.pin.withLock { $0 }, change.pending); XCTAssertNotEqual(installed, before)
            case .stablePin, .ownerJournal, .finalAnchor:
                XCTAssertEqual(f.pin.withLock { $0 }, .stable(change.target)); XCTAssertNotEqual(installed, before)
            }
            let pin = f.pin.withLock { $0 }
            let journalBytes = try Data(contentsOf: journal)
            let syncResults = base.world.withLock { $0.syncResults }
            switch step {
            case .stablePin:
                XCTAssertEqual(journalBytes, withdrawnJournal)
                XCTAssertEqual(syncResults, [true, true])
            case .ownerJournal:
                XCTAssertEqual(try base.vault.open(journalName), intent.targetBytes)
                XCTAssertEqual(syncResults, [true, true, true, false])
                XCTAssertEqual(base.events, [.anchor, .sync, .sync, .sync, .sync])
            case .finalAnchor:
                XCTAssertEqual(try base.vault.open(journalName), intent.targetBytes)
                XCTAssertEqual(syncResults, [true, true, true, true])
                XCTAssertEqual(base.events, [.anchor, .sync, .sync, .sync, .sync, .anchor])
            default:
                XCTAssertEqual(journalBytes, withdrawnJournal)
            }

            if !changeEligibility {
                base.resetEvents()
                XCTAssertEqual(controller.activate(request, setup: base.setup, replacement: base.bytes),
                               .reconciled(.init(owner: base.owner, operation: request.operation, phase: .active)))
                XCTAssertEqual(try base.protected(base.owner), .stable(intent.binding))
                XCTAssertEqual(try base.vault.open(journalName), intent.targetBytes)
                if step == .stablePin {
                    XCTAssertEqual(base.events, [.sync, .sync, .anchor])
                    XCTAssertNotEqual(try Data(contentsOf: journal), journalBytes)
                } else {
                    XCTAssertEqual(base.events, [.sync, .anchor])
                    XCTAssertEqual(try Data(contentsOf: journal), journalBytes)
                }
                XCTAssertEqual(try Data(contentsOf: f.url), installed)
                XCTAssertEqual(f.pin.withLock { $0 }, pin)
                return
            }
            base.world.withLock { $0.eligibility = .init(epoch: UUID(), sequence: $0.eligibility.sequence) }
            base.resetEvents()
            XCTAssertEqual(controller.reconcileInstalledSlot(request, setup: base.setup, replacement: base.bytes), .refused)
            XCTAssertEqual(controller.activate(request, setup: base.setup, replacement: base.bytes), .uncertain)
            XCTAssertEqual(base.events, [])
            XCTAssertEqual(f.pin.withLock { $0 }, pin)
            XCTAssertEqual(try Data(contentsOf: f.url), installed)
            XCTAssertEqual(try Data(contentsOf: journal), journalBytes)
        }
        for step in Step.allCases { try check(step, changeEligibility: true) }
        for step in [Step.stablePin, .ownerJournal, .finalAnchor] { try check(step, changeEligibility: false) }
    }

    func testPersistentRenewalSlotRefusesOldBytesAndReservedVersions() throws {
        let f = try PersistentSlotFixture(sequence: .max)
        let base = f.base
        defer { base.remove() }
        let request = try f.withdraw(base.owner)
        let bytes = try Data(contentsOf: f.url)
        let pin = f.pin.withLock { $0 }
        base.resetEvents()
        XCTAssertEqual(base.makeController(slot: f.slot).activate(request, setup: base.setup, replacement: base.bytes),
                       .refused)
        XCTAssertEqual(f.pin.withLock { $0 }, pin)
        XCTAssertEqual(try Data(contentsOf: f.url), bytes)
        XCTAssertEqual(base.world.withLock { $0.events }, [])

        f.pin.withLock { $0 = nil }
        XCTAssertNil(f.slot.read())
        f.pin.withLock { $0 = pin }
        let wrong = RenewalSealSlot.Envelope(format: 1, version: f.version,
                                              stamp: base.foreignSeal, bytes: base.bytes)
        XCTAssertTrue(f.vault.write(RenewalSealSlot.name, try wrong.encoded()))
        XCTAssertNil(f.slot.read(), "Even another valid record at the same revision has a different pin")
        try FileManager.default.removeItem(at: f.url)
        XCTAssertNil(f.slot.read())
        try bytes.write(to: f.url, options: .atomic)
        XCTAssertEqual(f.slot.read()?.version, f.version)
    }

    func testPersistentRenewalSlotRefusesReadAndInstallWhileSidecarHeld() throws {
        let f = try PersistentSlotFixture()
        let base = f.base
        defer { base.remove() }
        let request = try f.withdraw(base.owner)
        let prior = try Data(contentsOf: f.url)
        let journal = base.folder.appending(path: RenewalLedger.name(for: base.owner.uid))
        let priorJournal = try Data(contentsOf: journal)
        let pin = f.pin.withLock { $0 }
        let pinReads = f.pinReads.withLock { $0 }
        let anchorReads = base.world.withLock { $0.verificationReads }
        base.resetEvents()
        try base.lock.isLocked {
            XCTAssertNil(f.slot.read())
            XCTAssertEqual(base.makeController(slot: f.slot).activate(request, setup: base.setup, replacement: base.bytes),
                           .refused)
            XCTAssertEqual(f.pinReads.withLock { $0 }, pinReads)
            XCTAssertEqual(base.world.withLock { $0.verificationReads }, anchorReads)
            XCTAssertEqual(base.world.withLock { $0.events }, [])
            XCTAssertEqual(f.pin.withLock { $0 }, pin)
            XCTAssertEqual(try Data(contentsOf: f.url), prior)
            XCTAssertEqual(try Data(contentsOf: journal), priorJournal)
        }
        XCTAssertEqual(f.slot.read()?.version, f.version)
        let reply = RenewalTransitions.Receipt(owner: base.owner, operation: request.operation, phase: .active)
        XCTAssertEqual(base.makeController(slot: f.slot).activate(request, setup: base.setup, replacement: base.bytes),
                       .committed(reply))
        let installed = try Data(contentsOf: f.url)
        XCTAssertEqual(base.makeController(slot: f.slot).activate(request, setup: base.setup, replacement: base.bytes),
                       .reconciled(reply))
        XCTAssertEqual(base.world.withLock { $0.events.filter { $0 == .seal }.count }, 1)
        XCTAssertEqual(try Data(contentsOf: f.url), installed)
    }

    private nonisolated final class SealedAttemptSink: Sendable {
        let scope: Mutex<RenewalLedger.SealedAttempt?>
        let consumed = Mutex<[RenewalLedger.SealedAttempt]>([])

        init(_ attempt: RenewalLedger.SealedAttempt) { scope = Mutex(attempt) }

        func consume(_ attempt: RenewalLedger.SealedAttempt) -> Bool {
            scope.withLock {
                guard $0 == attempt else { return false }
                $0 = nil
                consumed.withLock { $0.append(attempt) }
                return true
            }
        }
    }

    private func sealedAttempt(_ f: PersistentSlotFixture) throws -> RenewalLedger.SealedAttempt {
        let base = f.base
        let request = try f.withdraw(base.owner)
        XCTAssertEqual(base.makeController(slot: f.slot).activate(request, setup: base.setup, replacement: base.bytes),
                       .committed(.init(owner: base.owner, operation: request.operation, phase: .active)))
        let envelope = try XCTUnwrap(f.slot.read())
        return .init(nonce: UUID(), eligibility: base.world.withLock { $0.eligibility },
                     slot: envelope.version, seal: try XCTUnwrap(envelope.stamp))
    }

    func testSealedConsumptionRejectsCachedSnapshotAfterSlotChanges() throws {
        let f = try PersistentSlotFixture(usesJournalVault: true)
        let base = f.base
        defer { base.remove() }
        let expected = try sealedAttempt(f)
        let oldBytes = try Data(contentsOf: f.url)
        let vacancy = try XCTUnwrap(expected.slot.successor)
        let foreign = try XCTUnwrap(vacancy.successor)
        let sameContent = try XCTUnwrap(foreign.successor)
        let newer = [
            RenewalSealSlot.Envelope(format: 1, version: vacancy, stamp: nil, bytes: nil),
            RenewalSealSlot.Envelope(format: 1, version: foreign, stamp: base.foreignSeal, bytes: base.bytes),
            RenewalSealSlot.Envelope(format: 1, version: sameContent, stamp: expected.seal, bytes: base.bytes),
        ]
        for record in newer {
            let sink = SealedAttemptSink(expected)
            let actual = try record.encoded()
            XCTAssertTrue(f.vault.write(RenewalSealSlot.name, actual))
            XCTAssertTrue(f.vault.syncDirectory())
            let pin = RenewalSealSlot.Protected.stable(.init(record.version, bytes: actual))
            f.pin.withLock { $0 = pin }
            XCTAssertEqual(f.slot.read(), record)
            base.resetEvents()
            XCTAssertEqual(f.slot.consumeSealedAttempt(expected, bytes: base.bytes,
                                                       consumeIfCurrent: sink.consume), .refused)
            XCTAssertTrue(sink.consumed.withLock { $0.isEmpty })
            XCTAssertEqual(try f.vault.open(RenewalSealSlot.name), actual)
            XCTAssertEqual(f.pin.withLock { $0 }, pin)
            XCTAssertEqual(base.world.withLock { $0.events }, [])
        }
        let sink = SealedAttemptSink(expected)
        try oldBytes.write(to: f.url, options: .atomic)
        XCTAssertNil(f.slot.read())
        XCTAssertEqual(f.slot.consumeSealedAttempt(expected, bytes: base.bytes,
                                                   consumeIfCurrent: sink.consume), .refused)
        XCTAssertTrue(sink.consumed.withLock { $0.isEmpty })
        XCTAssertEqual(try Data(contentsOf: f.url), oldBytes)
    }

    func testSealedConsumptionRejectsLatePinAndScopeDrift() throws {
        let f = try PersistentSlotFixture(usesJournalVault: true)
        let base = f.base
        defer { base.remove() }
        let expected = try sealedAttempt(f)
        let stable = f.pin.withLock { $0 }
        let sink = SealedAttemptSink(expected)
        let changedVersion = try XCTUnwrap(expected.eligibility.successor)
        let changed = RenewalLedger.SealedAttempt(nonce: expected.nonce, eligibility: changedVersion,
                                                  slot: expected.slot, seal: expected.seal)
        let reads = Mutex(0)
        for pinOnly in [true, false] {
            let changedLedger = RenewalLedger(vault: base.vault, lockIdentity: base.lock.identity, readAnchor: { uid in
                reads.withLock { $0 += 1 }
                if pinOnly { f.pin.withLock { $0 = nil } }
                else { sink.scope.withLock { $0 = changed } }
                return base.world.withLock { $0.anchors[uid].map(RenewalLedger.AnchorRead.present) ?? .missing }
            })
            XCTAssertEqual(f.makeSlot(ledger: changedLedger).consumeSealedAttempt(expected, bytes: base.bytes,
                                                                                  consumeIfCurrent: sink.consume), .refused)
            XCTAssertTrue(sink.consumed.withLock { $0.isEmpty })
            f.pin.withLock { $0 = stable }
        }
        XCTAssertEqual(reads.withLock { $0 }, 2)
        XCTAssertEqual(sink.scope.withLock { $0 }, changed)
    }

    func testSealedConsumptionIsSingleAndRespectsContention() throws {
        let f = try PersistentSlotFixture(usesJournalVault: true)
        let base = f.base
        defer { base.remove() }
        let expected = try sealedAttempt(f)
        let sink = SealedAttemptSink(expected)
        let reads = f.pinReads.withLock { $0 }
        try base.lock.isLocked {
            XCTAssertEqual(f.slot.consumeSealedAttempt(expected, bytes: base.bytes,
                                                       consumeIfCurrent: sink.consume), .refused)
        }
        XCTAssertEqual(f.pinReads.withLock { $0 }, reads)
        XCTAssertTrue(sink.consumed.withLock { $0.isEmpty })
        XCTAssertEqual(f.slot.consumeSealedAttempt(expected, bytes: base.bytes + Data([1]),
                                                   consumeIfCurrent: sink.consume), .refused)
        let wrongSlot = RenewalLedger.SealedAttempt(nonce: expected.nonce, eligibility: expected.eligibility,
                                                    slot: try XCTUnwrap(expected.slot.successor), seal: expected.seal)
        let wrongSlotSink = SealedAttemptSink(wrongSlot)
        XCTAssertEqual(f.slot.consumeSealedAttempt(wrongSlot, bytes: base.bytes) {
            XCTFail("A different slot revision reached the matching sink")
            return wrongSlotSink.consume($0)
        }, .refused)
        XCTAssertTrue(wrongSlotSink.consumed.withLock { $0.isEmpty })
        XCTAssertEqual(f.slot.consumeSealedAttempt(expected, bytes: base.bytes,
                                                   consumeIfCurrent: sink.consume), .consumed)
        XCTAssertEqual(f.slot.consumeSealedAttempt(expected, bytes: base.bytes,
                                                   consumeIfCurrent: sink.consume), .refused)
        XCTAssertEqual(sink.consumed.withLock { $0 }, [expected])
    }

    func testSealedConsumptionCompetingRequestsUseSameAttemptOnce() throws {
        let f = try PersistentSlotFixture(usesJournalVault: true)
        let base = f.base
        defer { base.remove() }
        let expected = try sealedAttempt(f)
        let sink = SealedAttemptSink(expected)
        let entered = expectation(description: "first request reached its journal")
        let competing = expectation(description: "second request entered the worker")
        let finished = expectation(description: "both requests settled")
        finished.expectedFulfillmentCount = 2
        let release = DispatchSemaphore(value: 0)
        let outcomes = Mutex<[RenewalLedger.Consumption]>([])
        let first = RenewalLedger(vault: base.vault, lockIdentity: base.lock.identity, readAnchor: { uid in
            entered.fulfill()
            if release.wait(timeout: .now() + .seconds(5)) != .success {
                XCTFail("Fixture did not release first journal read")
                return .unavailable
            }
            return base.world.withLock { $0.anchors[uid].map(RenewalLedger.AnchorRead.present) ?? .missing }
        })
        defer { release.signal() }
        DispatchQueue.global().async {
            let result = f.makeSlot(ledger: first).consumeSealedAttempt(expected, bytes: base.bytes,
                                                                        consumeIfCurrent: sink.consume)
            outcomes.withLock { $0.append(result) }
            finished.fulfill()
        }
        wait(for: [entered], timeout: 3)
        DispatchQueue.global().async {
            competing.fulfill()
            let result = f.slot.consumeSealedAttempt(expected, bytes: base.bytes,
                                                     consumeIfCurrent: sink.consume)
            outcomes.withLock { $0.append(result) }
            finished.fulfill()
        }
        wait(for: [competing], timeout: 3)
        release.signal()
        wait(for: [finished], timeout: 5)
        XCTAssertEqual(outcomes.withLock { $0.filter { $0 == .consumed }.count }, 1)
        XCTAssertEqual(outcomes.withLock { $0.filter { $0 == .refused }.count }, 1)
        XCTAssertEqual(sink.consumed.withLock { $0 }, [expected])
    }

    func testSealedConsumptionLosesGateBeforeOrAfterOneUse() throws {
        for after in [false, true] {
            let f = try PersistentSlotFixture(usesJournalVault: true)
            let base = f.base
            defer { base.remove() }
            let expected = try sealedAttempt(f)
            let sink = SealedAttemptSink(expected)
            let path = URL(fileURLWithPath: base.lock.path)
            let displaced = base.folder.appending(path: "displaced-fixture-lock")
            let loseGate: @Sendable () -> Void = {
                // Fault injection only. The ordinary consumer does no file work.
                do { try FileManager.default.moveItem(at: path, to: displaced) }
                catch { XCTFail("Could not displace fixture lock: \(error)") }
            }
            let ledger = RenewalLedger(vault: base.vault, lockIdentity: base.lock.identity, readAnchor: { uid in
                if !after { loseGate() }
                return base.world.withLock { $0.anchors[uid].map(RenewalLedger.AnchorRead.present) ?? .missing }
            })
            let outcome = f.makeSlot(ledger: ledger).consumeSealedAttempt(expected, bytes: base.bytes) {
                let didConsume = sink.consume($0)
                if after && didConsume { loseGate() }
                return didConsume
            }
            XCTAssertEqual(outcome, .uncertain)
            XCTAssertEqual(sink.consumed.withLock { $0 }, after ? [expected] : [])
            try FileManager.default.moveItem(at: displaced, to: path)
            // Inspect the preserved scope only; never retry the uncertain attempt.
            XCTAssertEqual(sink.scope.withLock { $0 }, after ? nil : expected)
        }
    }

    func testSealedConsumptionRejectsSameUIDRebirthAndSetupChangeIndependently() throws {
        let f = try PersistentSlotFixture(usesJournalVault: true)
        let base = f.base
        defer { base.remove() }
        let expected = try sealedAttempt(f)
        let reborn = RenewalLedger.Owner(uid: expected.seal.owner.uid, incarnation: UUID())
        let replaced = [
            RenewalLedger.SealStamp(owner: reborn, operation: expected.seal.operation,
                                    setup: expected.seal.setup, bytes: base.bytes),
            RenewalLedger.SealStamp(owner: expected.seal.owner, operation: expected.seal.operation,
                                    setup: "another-fixture-setup", bytes: base.bytes),
        ]
        for stamp in replaced {
            // Change only one scope field after the request was captured, preserving the pin, journal and stamp on disk.
            let scope = RenewalLedger.SealedAttempt(nonce: expected.nonce, eligibility: expected.eligibility,
                                                    slot: expected.slot, seal: stamp)
            let sink = SealedAttemptSink(scope)
            let reached = Mutex(false)
            XCTAssertEqual(f.slot.consumeSealedAttempt(expected, bytes: base.bytes) {
                reached.withLock { $0 = true }
                return sink.consume($0)
            }, .refused)
            XCTAssertTrue(reached.withLock { $0 }, "The current on-disk proof remained exact")
            XCTAssertEqual(sink.scope.withLock { $0 }, scope)
            XCTAssertTrue(sink.consumed.withLock { $0.isEmpty })
        }
    }

    func testSealedConsumptionRejectsDifferentVerifiedOwnerJournal() throws {
        let f = try PersistentSlotFixture(usesJournalVault: true)
        let base = f.base
        defer { base.remove() }
        let expected = try sealedAttempt(f)
        let sink = SealedAttemptSink(expected)
        guard case .verified(_, let original) = base.ledger.read(base.owner)
        else { return XCTFail("Expected verified original journal") }
        for unavailable in [RenewalLedger.AnchorRead.missing, .unavailable] {
            let ledger = RenewalLedger(vault: base.vault, lockIdentity: base.lock.identity, readAnchor: { _ in unavailable })
            let slot = f.makeSlot(ledger: ledger)
            XCTAssertEqual(slot.read()?.stamp, expected.seal)
            XCTAssertEqual(slot.consumeSealedAttempt(expected, bytes: base.bytes) {
                XCTFail("An absent or inaccessible anchor reached the sink")
                return sink.consume($0)
            }, .refused)
            XCTAssertTrue(sink.consumed.withLock { $0.isEmpty })
        }
        let otherStamp = RenewalLedger.SealStamp(owner: base.owner, operation: original.operation,
                                                setup: expected.seal.setup, bytes: base.bytes + Data([1]))
        let wrong = RenewalLedger.Journal(format: 1, owner: base.owner, operation: original.operation,
                                          phase: .active, priorAnchor: original.priorAnchor, priorSeal: original.priorSeal,
                                          activeSeal: otherStamp, activationProof: original.activationProof)
        let bound = try base.install(wrong)
        XCTAssertEqual(base.ledger.read(base.owner), .verified(bound, wrong))
        XCTAssertEqual(f.slot.read()?.stamp, expected.seal)
        XCTAssertEqual(f.slot.consumeSealedAttempt(expected, bytes: base.bytes,
                                                   consumeIfCurrent: sink.consume), .refused)
        XCTAssertTrue(sink.consumed.withLock { $0.isEmpty })
        _ = try base.install(original)
        XCTAssertEqual(f.slot.consumeSealedAttempt(expected, bytes: base.bytes,
                                                   consumeIfCurrent: sink.consume), .consumed)
        XCTAssertEqual(sink.consumed.withLock { $0 }, [expected])
    }

    private nonisolated final class TransitionFixture: Sendable {
        typealias Anchor = RenewalLedger.Anchor
        typealias ProtectedAnchor = RenewalLedger.ProtectedAnchor
        typealias Version = RenewalLedger.Version
        typealias Owner = RenewalLedger.Owner
        typealias Seal = RenewalLedger.SealStamp

        enum Point: Equatable, Sendable {
            case anchorBefore, anchorAfter, anchorReadback, setupAfterAnchor, journalSync, cleanBefore, cleanAfter, stageProofLostOnClean
            case sealBefore, sealAfter, sealReadback, foreignDuringJournal, setupDuringJournal
            case activationBefore, activationAfter, activationJournalSync, ownerSwitchAtStablePin, ownerSwitchAtFinalAnchor
            case invalidateBefore, liveAfterInvalidation, liveOnStageCheck, demandOnStageCheck, ownerOnStageCheck
        }
        enum Event: Equatable, Sendable { case anchor, seal, sync, invalidate(Owner) }
        struct World: Sendable {
            var owner: Owner? { didSet { if owner != oldValue { eligibility = next(eligibility) } } }
            var engine = RenewalTransitions.EngineUse.idle {
                didSet { if engine != oldValue { eligibility = next(eligibility) } }
            }
            var onDemand = true { didSet { if onDemand != oldValue { eligibility = next(eligibility) } } }
            var anchors: [uid_t: ProtectedAnchor] = [:]
            var invalidated: [uid_t: RenewalTransitions.StageWithdrawal] = [:]
            var seal = RenewalTransitions.GlobalSeal.missing { didSet { if seal != oldValue { slot = next(slot) } } }
            var slot = Version(epoch: UUID(), sequence: 0)
            var eligibility = Version(epoch: UUID(), sequence: 0)
            var setup = "synthetic-setup"
            var cut: Point?
            var competingAnchor: ProtectedAnchor?
            var events: [Event] = []
            var syncResults: [Bool] = []
            var verificationReads = 0

            func renewalEvidence() -> RenewalTransitions.Evidence {
                .init(authenticatedOwner: owner, engine: engine, onDemandSuspended: onDemand,
                      globalSeal: seal, setup: setup, sealSlotVersion: slot, eligibilityVersion: eligibility)
            }

            private func next(_ version: Version) -> Version {
                .init(epoch: version.epoch, sequence: version.sequence + 1)
            }
        }

        let owner = Owner(uid: 501, incarnation: UUID())
        let other = Owner(uid: 502, incarnation: UUID())
        let folder: URL
        let bytes = Data("synthetic tunnel".utf8)
        let setup = "synthetic-setup"
        let staged = Staging()
        let world = Mutex(World())
        final class InstallHold: Sendable {
            let entered = DispatchSemaphore(value: 0)
            let release = DispatchSemaphore(value: 0)
        }
        let installHold = Mutex<InstallHold?>(nil)
        private let key = SymmetricKey(size: .bits256)

        var foreignSeal: Seal {
            .init(owner: other, operation: .init(generation: 1, revision: 2, nonce: other.incarnation),
                  setup: setup, bytes: bytes)
        }

        let lock: LockFixture

        init(folder: URL? = nil) throws {
            self.folder = folder ?? FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
            lock = try .init(folder: self.folder)
            world.withLock { $0.owner = owner }
        }

        var vault: Sealed {
            Sealed(dir: folder, sync: {
                self.world.withLock { state in
                    state.events.append(.sync)
                    switch state.cut {
                    case .foreignDuringJournal: state.seal = .verified(self.foreignSeal)
                    case .setupDuringJournal: state.setup = "edited-setup"
                    default: break
                    }
                    let synced = state.cut == .activationJournalSync
                        ? state.syncResults.count != 3 : state.cut != .journalSync
                    state.syncResults.append(synced)
                    return synced
                }
            }, key: { self.key })
        }

        var ledger: RenewalLedger {
            RenewalLedger(vault: vault, lockIdentity: lock.identity, readAnchor: { uid in
                self.world.withLock { state in
                    state.verificationReads += 1
                    if state.cut == .anchorReadback && state.events.contains(.anchor) { return .unavailable }
                    return state.anchors[uid].map(RenewalLedger.AnchorRead.present) ?? .missing
                }
            })
        }

        var controller: RenewalTransitions { makeController() }

        func makeController(slot: RenewalSealSlot? = nil, bindSlot: Bool = false) -> RenewalTransitions {
            let evidence: @Sendable () -> RenewalTransitions.Evidence = {
                let persisted = bindSlot ? nil : slot?.readWithinGate()
                return self.world.withLock {
                    $0.verificationReads += 1
                    return .init(authenticatedOwner: $0.owner, engine: $0.engine, onDemandSuspended: $0.onDemand,
                          globalSeal: slot == nil ? $0.seal : persisted?.seal ?? .unavailable, setup: $0.setup,
                          sealSlotVersion: slot == nil ? $0.slot : persisted?.version, eligibilityVersion: $0.eligibility)
                }
            }
            let commitAnchor: @Sendable (ProtectedAnchor, ProtectedAnchor, RenewalTransitions.EligibilityCheck) -> Bool = {
                old, new, eligible in
                self.world.withLock {
                    $0.events.append(.anchor)
                    if $0.cut == .ownerSwitchAtFinalAnchor, case .activating = old, case .stable = new {
                        $0.owner = self.other
                        $0.owner = self.owner
                    }
                    guard $0.anchors[old.owner.uid] == old, new.owner == old.owner,
                          eligible($0.renewalEvidence()) else { return false }
                    if let competing = $0.competingAnchor {
                        switch (new, competing) {
                        case (.withdrawing, .withdrawing), (.activating, .activating), (.stable, .stable):
                            $0.anchors[old.owner.uid] = competing
                            $0.competingAnchor = nil
                            return false
                        default: break
                        }
                    }
                    if case .activating = new {
                        guard $0.cut != .activationBefore else { return false }
                        $0.anchors[old.owner.uid] = new
                        return $0.cut != .activationAfter
                    }
                    guard $0.cut != .anchorBefore else { return false }
                    if case .withdrawnClean = new, $0.cut == .cleanBefore { return false }
                    $0.anchors[old.owner.uid] = new
                    if $0.cut == .setupAfterAnchor { $0.setup = "edited-setup" }
                    if case .withdrawnClean = new {
                        if $0.cut == .cleanAfter { return false }
                        if $0.cut == .stageProofLostOnClean { $0.invalidated[old.owner.uid] = nil }
                    }
                    return $0.cut != .anchorAfter
                }
            }
            let installSeal: @Sendable (RenewalTransitions.GlobalSeal, Version, Seal, Version, Data,
                                        RenewalTransitions.EligibilityCheck) -> Bool = {
                expected, expectedSlot, stamp, targetSlot, bytes, eligible in
                if let slot {
                    self.world.withLock { $0.events.append(.seal) }
                    return slot.installWithinGate(expected: expected, priorVersion: expectedSlot, target: stamp,
                                                  targetVersion: targetSlot, bytes: bytes, eligible: eligible)
                }
                let success = self.world.withLock {
                    $0.events.append(.seal)
                    guard $0.cut != .sealBefore, eligible($0.renewalEvidence()), $0.seal == expected, $0.slot == expectedSlot,
                          expectedSlot.successor == targetSlot,
                          stamp.content == RenewalLedger.digest(bytes) else { return false }
                    $0.seal = $0.cut == .sealReadback ? .unavailable : .verified(stamp)
                    $0.slot = targetSlot
                    return $0.cut != .sealAfter
                }
                if let hold = self.installHold.withLock({ $0 }) {
                    hold.entered.signal()
                    return hold.release.wait(timeout: .now() + .seconds(5)) == .success && success
                }
                return success
            }
            let invalidateStages: @Sendable (RenewalTransitions.StageWithdrawal) -> Bool = { withdrawal in
                self.world.withLock {
                    $0.events.append(.invalidate(withdrawal.owner))
                    guard $0.cut != .invalidateBefore else { return false }
                    self.staged.clear(uid: withdrawal.owner.uid)
                    $0.invalidated[withdrawal.owner.uid] = withdrawal
                    if $0.cut == .liveAfterInvalidation { $0.engine = .live }
                    return true
                }
            }
            let stagesInvalidated: @Sendable (RenewalTransitions.StageWithdrawal) -> Bool = { withdrawal in
                self.world.withLock {
                    $0.verificationReads += 1
                    guard $0.invalidated[withdrawal.owner.uid] == withdrawal else { return false }
                    switch $0.cut {
                    case .liveOnStageCheck: $0.engine = .live
                    case .demandOnStageCheck: $0.onDemand = false
                    case .ownerOnStageCheck: $0.owner = self.other
                    default: break
                    }
                    return true
                }
            }
            if bindSlot, let slot {
                return RenewalTransitions(slot: slot, evidence: evidence, commitAnchor: commitAnchor,
                                          invalidateStages: invalidateStages, stagesInvalidated: stagesInvalidated)
            }
            return RenewalTransitions(ledger: ledger, evidence: evidence, commitAnchor: commitAnchor,
                                      installSeal: installSeal, invalidateStages: invalidateStages,
                                      stagesInvalidated: stagesInvalidated)
        }

        func install(_ journal: RenewalLedger.Journal) throws -> Anchor {
            let bytes = try RenewalLedger.encode(journal)
            XCTAssertTrue(ledger.replaceJournal(journal, for: journal.owner, bytes: bytes))
            let anchor = Anchor.binding(journal, bytes: bytes)
            world.withLock {
                $0.anchors[journal.owner.uid] = .stable(anchor)
                $0.events = []
            }
            return anchor
        }

        func enroll(_ owner: Owner) throws -> Anchor {
            try install(.init(format: 1, owner: owner,
                operation: .init(generation: 0, revision: 0, nonce: UUID()),
                phase: .enrolled, priorAnchor: nil, priorSeal: nil, activeSeal: nil))
        }

        func request(after anchor: Anchor, generation: UInt64 = 1, revision: UInt64,
                     priorSeal: Seal? = nil, nonce: UUID = UUID()) -> RenewalTransitions.Request {
            .init(owner: anchor.owner, expected: anchor,
                  operation: .init(generation: generation, revision: revision, nonce: nonce), priorSeal: priorSeal)
        }

        func protected(_ owner: Owner) throws -> ProtectedAnchor {
            try XCTUnwrap(world.withLock { $0.anchors[owner.uid] })
        }

        func anchor(_ owner: Owner) throws -> Anchor {
            switch try protected(owner) {
            case .stable(let anchor), .withdrawnClean(let anchor): return anchor
            case .withdrawing(let intent): return intent.binding
            case .activating(let intent): return intent.binding
            }
        }

        func withdrawal(_ request: RenewalTransitions.Request, setup: String) -> RenewalTransitions.WithdrawalRequest {
            world.withLock {
                .init(operation: request, setup: setup, proof: .init(sealSlot: $0.slot, eligibility: $0.eligibility))
            }
        }

        func resetEvents(_ point: Point? = nil) {
            world.withLock {
                $0.events = []
                $0.syncResults = []
                $0.cut = point
            }
        }

        func proposedActivation(_ request: RenewalTransitions.Request, replacement: Data) throws -> RenewalLedger.ActivationIntent {
            let proof = try world.withLock { state in
                RenewalLedger.ActivationProof(priorSlot: state.slot, targetSlot: try XCTUnwrap(state.slot.successor),
                                              eligibility: state.eligibility)
            }
            let seal = Seal(owner: request.owner, operation: request.operation, setup: setup, bytes: replacement)
            let journal = RenewalLedger.Journal(format: 1, owner: request.owner, operation: request.operation,
                phase: .active, priorAnchor: request.expected, priorSeal: request.priorSeal, activeSeal: seal,
                activationProof: proof)
            let bytes = try RenewalLedger.encode(journal)
            return .init(predecessor: request.expected, target: journal, targetBytes: bytes,
                         binding: .binding(journal, bytes: bytes))
        }

        var events: [Event] { world.withLock { $0.events } }

        func admits(_ owner: Owner) -> Bool {
            let current = world.withLock { ($0.seal, $0.setup, $0.slot) }
            guard case .verified(let stamp) = current.0 else { return false }
            return ledger.matchesActiveSeal(owner: owner, setup: current.1, seal: stamp, bytes: bytes, slotVersion: current.2)
        }

        func remove() { try? FileManager.default.removeItem(at: folder) }
    }

    func testRenewalGateReportsBusyWithoutReadingEvidence() throws {
        let f = try PersistentSlotFixture(usesJournalVault: true)
        let base = f.base
        defer { base.remove() }
        let slot = f.slot
        let controller = base.makeController(slot: slot, bindSlot: true)
        let enrolled = try base.enroll(base.owner)
        let withdrawal = base.withdrawal(base.request(after: enrolled, revision: 1), setup: base.setup)
        let withdrawn = RenewalTransitions.Receipt(owner: base.owner, operation: withdrawal.operation.operation, phase: .withdrawn)
        XCTAssertEqual(controller.withdrawOutcome(withdrawal), .entered(.committed(withdrawn)))
        let request = base.request(after: try base.anchor(base.owner), revision: 2)
        f.inject(.stableBefore)
        XCTAssertEqual(controller.activateOutcome(request, setup: base.setup, replacement: base.bytes), .entered(.uncertain))
        f.inject(nil)
        guard case .activating(let intent) = try base.protected(base.owner),
              let change = intent.slotChange, let seal = intent.target.activeSeal else { return XCTFail("Missing interrupted fixture") }
        let attempt = RenewalLedger.SealedAttempt(nonce: UUID(), eligibility: base.world.withLock { $0.eligibility },
                                                   slot: change.target.version, seal: seal)
        let consumption = SealedAttemptSink(attempt)
        let journal = base.folder.appending(path: RenewalLedger.name(for: base.owner.uid))
        let predecessor = try Data(contentsOf: journal)
        let replacement = try Data(contentsOf: f.url)
        base.resetEvents()
        let evidenceReads = base.world.withLock { $0.verificationReads }
        let pinReads = f.pinReads.withLock { $0 }
        try base.lock.isLocked {
            XCTAssertEqual(base.ledger.readOutcome(base.owner), .busy)
            XCTAssertEqual(slot.readOutcome(), .busy)
            XCTAssertEqual(controller.withdrawOutcome(withdrawal), .busy)
            XCTAssertEqual(controller.activateOutcome(request, setup: base.setup, replacement: base.bytes), .busy)
            XCTAssertEqual(controller.reconcileInstalledSlotOutcome(request, setup: base.setup, replacement: base.bytes), .busy)
            XCTAssertEqual(slot.consumeSealedAttemptOutcome(attempt, bytes: base.bytes, consumeIfCurrent: consumption.consume), .busy)
        }
        XCTAssertEqual(base.events, [])
        XCTAssertEqual(base.world.withLock { $0.verificationReads }, evidenceReads)
        XCTAssertEqual(f.pinReads.withLock { $0 }, pinReads)
        XCTAssertEqual(consumption.consumed.withLock { $0 }, [])
        XCTAssertEqual(f.pin.withLock { $0 }, change.pending)
        XCTAssertEqual(try base.protected(base.owner), .activating(intent))
        XCTAssertEqual(try Data(contentsOf: f.url), replacement)
        XCTAssertEqual(try Data(contentsOf: journal), predecessor)

        XCTAssertEqual(base.ledger.readOutcome(base.owner), .entered(.unavailable))
        XCTAssertEqual(slot.readOutcome(), .entered(nil))
        XCTAssertEqual(controller.activateOutcome(request, setup: base.setup, replacement: base.bytes), .entered(.uncertain))
        XCTAssertEqual(controller.reconcileInstalledSlotOutcome(request, setup: base.setup, replacement: base.bytes),
                       .entered(.confirmed))
        XCTAssertEqual(controller.activateOutcome(request, setup: base.setup, replacement: base.bytes),
                       .entered(.reconciled(.init(owner: base.owner, operation: request.operation, phase: .active))))
        XCTAssertEqual(slot.consumeSealedAttemptOutcome(attempt, bytes: base.bytes, consumeIfCurrent: consumption.consume),
                       .entered(.consumed))
        XCTAssertEqual(consumption.consumed.withLock { $0 }, [attempt])
    }

    func testRenewalGateSeparatesUnavailableSidecarFromCorruptEvidence() throws {
        let f = try LedgerFixture()
        defer { f.remove() }
        let active = f.record(.active)
        let anchor = RenewalLedger.Anchor.binding(active, bytes: try f.install(active))
        let calls = Mutex(0)
        let ledger = RenewalLedger(vault: f.vault, lockIdentity: f.lock.identity, readAnchor: { _ in
            calls.withLock { $0 += 1 }
            return f.anchor.withLock { $0 }
        })
        let wrongIdentity = RenewalLockIdentity(device: f.lock.identity.device, inode: f.lock.identity.inode ^ 1)
        let wrong = RenewalLedger(vault: f.vault, lockIdentity: wrongIdentity, readAnchor: { _ in
            XCTFail("Unpinned sidecar entered the ledger")
            return .unavailable
        })
        let path = URL(fileURLWithPath: f.lock.path)
        try f.lock.isLocked {
            XCTAssertEqual(wrong.readOutcome(f.owner), .unavailable)
            XCTAssertEqual(chmod(path.path, 0o640), 0)
            XCTAssertEqual(ledger.readOutcome(f.owner), .unavailable, "Even a held sidecar must match the pinned identity")
            XCTAssertEqual(chmod(path.path, RenewalLockIdentity.currentMode), 0)
        }
        let moved = f.folder.appending(path: "moved")
        try FileManager.default.moveItem(at: path, to: moved)
        XCTAssertEqual(ledger.readOutcome(f.owner), .unavailable)
        XCTAssertEqual(calls.withLock { $0 }, 0)
        try FileManager.default.moveItem(at: moved, to: path)
        let journal = f.folder.appending(path: RenewalLedger.name(for: f.owner.uid))
        let saved = try Data(contentsOf: journal)
        try Data([0]).write(to: journal, options: .atomic)
        XCTAssertEqual(ledger.readOutcome(f.owner), .entered(.unavailable))
        try saved.write(to: journal, options: .atomic)
        XCTAssertEqual(ledger.readOutcome(f.owner), .entered(.verified(anchor, active)))
    }

    func testRenewalGateRejectsReentryAndDoesNotReturnResultAfterLoss() throws {
        let f = try PersistentSlotFixture(usesJournalVault: true)
        let base = f.base
        defer { base.remove() }
        let attempt = try sealedAttempt(f)
        let consumed = Mutex(0)
        let result = f.slot.consumeSealedAttemptOutcome(attempt, bytes: base.bytes) { _ in
            let reads = base.world.withLock { $0.verificationReads }
            XCTAssertEqual(base.ledger.readOutcome(base.owner), .unavailable, "Nested entry never probes the sidecar")
            XCTAssertEqual(base.world.withLock { $0.verificationReads }, reads)
            consumed.withLock { $0 += 1 }
            XCTAssertEqual(chmod(base.lock.path, 0o640), 0)
            return true
        }
        XCTAssertEqual(result, .lost)
        XCTAssertEqual(consumed.withLock { $0 }, 1)
        XCTAssertEqual(f.slot.readOutcome(), .unavailable)
        XCTAssertEqual(chmod(base.lock.path, RenewalLockIdentity.currentMode), 0)
        guard case .entered(let current?) = f.slot.readOutcome() else { return XCTFail("Explicit read should enter after repair") }
        XCTAssertEqual(current.stamp, attempt.seal)
        XCTAssertEqual(consumed.withLock { $0 }, 1, "Only another explicit invocation could take action")
    }

    func testRenewalFileGateContentionDeniesAdmissionAndTransitions() throws {
        let f = try TransitionFixture()
        defer { f.remove() }
        let enrolled = try f.enroll(f.owner)
        let first = f.withdrawal(f.request(after: enrolled, revision: 1), setup: f.setup)
        guard case .committed = f.controller.withdraw(first) else { return XCTFail("Fixture withdrawal") }
        let clean = try f.anchor(f.owner)
        let activation = f.request(after: clean, revision: 2)
        let name = RenewalLedger.name(for: f.owner.uid)
        let journalFile = f.folder.appending(path: name)
        let cleanCiphertext = try Data(contentsOf: journalFile)
        let (sealBefore, slotBefore, verificationReads) = f.world.withLock { ($0.seal, $0.slot, $0.verificationReads) }
        f.resetEvents()
        try f.lock.isLocked {
            XCTAssertEqual(f.controller.activate(activation, setup: f.setup, replacement: f.bytes), .refused)
        }
        XCTAssertEqual(f.events, [])
        XCTAssertEqual(f.world.withLock { $0.verificationReads }, verificationReads)
        XCTAssertEqual(try f.protected(f.owner), .withdrawnClean(clean))
        XCTAssertEqual(f.world.withLock { $0.seal }, sealBefore)
        XCTAssertEqual(f.world.withLock { $0.slot }, slotBefore)
        XCTAssertEqual(try Data(contentsOf: journalFile), cleanCiphertext)

        let activated = RenewalTransitions.Receipt(owner: f.owner, operation: activation.operation, phase: .active)
        XCTAssertEqual(f.controller.activate(activation, setup: f.setup, replacement: f.bytes), .committed(activated))
        let activeCiphertext = try Data(contentsOf: journalFile)
        XCTAssertEqual(f.controller.activate(activation, setup: f.setup, replacement: f.bytes), .reconciled(activated))
        XCTAssertEqual(f.events.filter { $0 == .seal }.count, 1)
        XCTAssertEqual(try Data(contentsOf: journalFile), activeCiphertext)
        guard case .verified(let active, let journal) = f.ledger.read(f.owner) else { return XCTFail("Expected verified fixture") }
        XCTAssertTrue(f.admits(f.owner), "Admission otherwise succeeds")
        let bytes = try f.vault.open(name)
        let next = f.withdrawal(f.request(after: active, generation: 2, revision: 3, priorSeal: journal.activeSeal), setup: f.setup)
        let nextJournal = RenewalLedger.Journal(format: 1, owner: f.owner, operation: next.operation.operation,
            phase: .withdrawn, priorAnchor: active, priorSeal: journal.activeSeal, activeSeal: nil,
            withdrawalSetup: next.setup, withdrawalProof: next.proof)
        let nextBytes = try RenewalLedger.encode(nextJournal)
        let anchorReads = Mutex(0)
        let counting = RenewalLedger(vault: f.vault, lockIdentity: f.lock.identity, readAnchor: { uid in
            anchorReads.withLock { $0 += 1 }
            return f.world.withLock { $0.anchors[uid].map(RenewalLedger.AnchorRead.present) ?? .missing }
        })
        f.resetEvents()
        try f.lock.isLocked {
            XCTAssertEqual(counting.read(f.owner), .unavailable)
            XCTAssertEqual(counting.read(f.other), .unavailable, "Both owners use the same gate")
            XCTAssertFalse(counting.matchesActiveSeal(owner: f.owner, setup: f.setup, seal: journal.activeSeal,
                                                     bytes: f.bytes, slotVersion: f.world.withLock { $0.slot }))
            XCTAssertEqual(f.controller.withdraw(next), .refused)
            XCTAssertFalse(counting.replaceJournal(nextJournal, for: f.owner, bytes: nextBytes))
        }
        XCTAssertEqual(anchorReads.withLock { $0 }, 0)
        XCTAssertEqual(f.events, [])
        XCTAssertEqual(try f.vault.open(name), bytes)
        XCTAssertTrue(f.admits(f.owner))
        guard case .committed = f.controller.withdraw(next) else { return XCTFail("Explicit retry should reread the predecessor") }
        XCTAssertFalse(f.admits(f.owner))
    }

    func testRenewalFileGateRejectsMissingOrReplacedSidecarBeforeEvidence() throws {
        enum Drift: CaseIterable { case missing, replacement, symlink, hardLink, permissions, directory }
        for change in Drift.allCases {
            let f = try LedgerFixture()
            defer { f.remove() }
            let active = f.record(.active)
            _ = try f.install(active)
            XCTAssertTrue(f.admits(active))

            let file = URL(fileURLWithPath: f.lock.path)
            let moved = f.folder.appending(path: "moved")
            switch change {
            case .permissions:
                XCTAssertEqual(chmod(file.path, 0o640), 0)
            case .hardLink:
                XCTAssertEqual(link(file.path, moved.path), 0)
            default:
                try FileManager.default.moveItem(at: file, to: moved)
                switch change {
                case .replacement:
                    let replacement = Darwin.open(file.path, O_RDONLY | O_CLOEXEC | O_CREAT | O_EXCL, RenewalLockIdentity.currentMode)
                    guard replacement >= 0 else { return XCTFail("Fixture replacement") }
                    Darwin.close(replacement)
                case .symlink:
                    try FileManager.default.createSymbolicLink(at: file, withDestinationURL: moved)
                case .directory:
                    try FileManager.default.createDirectory(at: file, withIntermediateDirectories: false)
                case .missing, .permissions, .hardLink:
                    break
                }
            }

            let ledger = RenewalLedger(vault: f.vault, lockIdentity: f.lock.identity, readAnchor: { _ in
                XCTFail("Invalid sidecar entered the ledger: \(change)")
                return .unavailable
            })
            XCTAssertEqual(ledger.read(f.owner), .unavailable)
            XCTAssertFalse(ledger.matchesActiveSeal(owner: f.owner, setup: f.setup, seal: active.activeSeal,
                                                    bytes: f.bytes, slotVersion: f.slot))
            XCTAssertEqual(FileManager.default.fileExists(atPath: file.path), change != .missing)
        }
    }

    func testRenewalFileGateCannotCommitAfterReplacingTheHeldSidecar() throws {
        let f = try TransitionFixture()
        defer { f.remove() }
        let enrolled = try f.enroll(f.owner)
        let request = f.withdrawal(f.request(after: enrolled, revision: 1), setup: f.setup)
        let file = URL(fileURLWithPath: f.lock.path)
        let moved = f.folder.appending(path: "moved")
        let evidenceReads = Mutex(0)
        let name = RenewalLedger.name(for: f.owner.uid)
        let before = try f.vault.open(name)
        let controller = RenewalTransitions(ledger: f.ledger, evidence: {
            let read = evidenceReads.withLock { count in count += 1; return count }
            if read == 2 {
                do {
                    try FileManager.default.moveItem(at: file, to: moved)
                    let fd = Darwin.open(file.path, O_RDONLY | O_CLOEXEC | O_CREAT | O_EXCL, RenewalLockIdentity.currentMode)
                    if fd >= 0 { Darwin.close(fd) }
                    else { XCTFail("Fixture replacement") }
                } catch { XCTFail("Fixture rename failed: \(error)") }
            }
            return f.world.withLock {
                .init(authenticatedOwner: $0.owner, engine: $0.engine, onDemandSuspended: $0.onDemand,
                      globalSeal: $0.seal, setup: $0.setup, sealSlotVersion: $0.slot, eligibilityVersion: $0.eligibility)
            }
        }, commitAnchor: { _, _, _ in XCTFail("Lost gate allowed anchor commit"); return false },
           installSeal: { _, _, _, _, _, _ in XCTFail("Lost gate allowed seal install"); return false },
           invalidateStages: { _ in XCTFail("Lost gate allowed invalidation"); return false },
           stagesInvalidated: { _ in false })
        XCTAssertEqual(controller.withdraw(request), .uncertain)
        XCTAssertEqual(evidenceReads.withLock { $0 }, 2)
        XCTAssertEqual(try f.vault.open(name), before)
        XCTAssertEqual(try f.protected(f.owner), .stable(enrolled))
        XCTAssertEqual(f.ledger.read(f.owner), .unavailable)
        try FileManager.default.removeItem(at: file)
        try FileManager.default.moveItem(at: moved, to: file)
        XCTAssertEqual(f.ledger.read(f.owner), .verified(enrolled, try XCTUnwrap(before.flatMap {
            try? JSONDecoder().decode(RenewalLedger.Journal.self, from: $0)
        })))
    }

    func testRenewalTransitionsWithdrawAndActivateInOrder() throws {
        let f = try TransitionFixture()
        defer { f.remove() }
        let controller = f.controller
        let enrolled = try f.enroll(f.owner)
        let mine = try f.staged.stage("old", persist: true, uid: f.owner.uid, epoch: 0)
        let other = try f.staged.stage("other", persist: true, uid: f.other.uid, epoch: 0)
        let withdrawal = f.request(after: enrolled, revision: 1)
        let withdrawn = RenewalTransitions.Receipt(owner: f.owner, operation: withdrawal.operation, phase: .withdrawn)
        XCTAssertEqual(controller.withdraw(f.withdrawal(withdrawal, setup: f.setup)), .committed(withdrawn))
        XCTAssertEqual(f.events, [.anchor, .sync, .sync, .invalidate(f.owner), .anchor])
        XCTAssertNil(f.staged.take(mine.token))
        XCTAssertNotNil(f.staged.take(other.token))
        XCTAssertFalse(f.admits(f.owner))

        f.resetEvents()
        let rebooted = f.controller
        let fresh = try f.staged.stage("new", persist: true, uid: f.owner.uid, epoch: f.staged.epoch(for: f.owner.uid))
        XCTAssertEqual(rebooted.withdraw(f.withdrawal(withdrawal, setup: f.setup)), .reconciled(withdrawn))
        XCTAssertEqual(f.events, [.sync])
        XCTAssertNotNil(f.staged.take(fresh.token), "A clean replay does not invalidate again")
        let replacementSetup = "replacement-setup"
        f.world.withLock { $0.setup = replacementSetup }
        f.resetEvents()
        XCTAssertEqual(rebooted.withdraw(f.withdrawal(withdrawal, setup: f.setup)), .refused)
        XCTAssertEqual(rebooted.withdraw(f.withdrawal(withdrawal, setup: replacementSetup)), .refused)
        XCTAssertEqual(f.events, [], "Neither the old setup nor a changed request can replay the withdrawal")
        let anchor = try f.anchor(f.owner)
        let activation = f.request(after: anchor, revision: 2)
        let active = RenewalTransitions.Receipt(owner: f.owner, operation: activation.operation, phase: .active)
        f.resetEvents()
        XCTAssertEqual(rebooted.activate(activation, setup: replacementSetup, replacement: f.bytes), .committed(active))
        XCTAssertEqual(f.events, [.anchor, .seal, .sync, .sync, .anchor])
        XCTAssertTrue(f.admits(f.owner))

        f.resetEvents()
        XCTAssertEqual(rebooted.activate(activation, setup: replacementSetup, replacement: f.bytes), .reconciled(active))
        XCTAssertEqual(rebooted.activate(activation, setup: replacementSetup, replacement: f.bytes + Data([1])), .refused)
        XCTAssertEqual(rebooted.withdraw(f.withdrawal(withdrawal, setup: f.setup)), .refused)
        XCTAssertEqual(f.events, [.sync])
        let currentSeal = try XCTUnwrap({
            if case .verified(let seal) = f.world.withLock({ $0.seal }) { return seal }
            return nil
        }())
        let currentAnchor = try f.anchor(f.owner)
        f.world.withLock { $0.setup = "later-setup" }
        f.resetEvents()
        XCTAssertFalse(f.admits(f.owner))
        XCTAssertEqual(rebooted.activate(activation, setup: replacementSetup, replacement: f.bytes), .refused)
        XCTAssertEqual(rebooted.activate(activation, setup: "later-setup", replacement: f.bytes), .refused)
        XCTAssertEqual(rebooted.withdraw(f.withdrawal(f.request(after: currentAnchor, generation: 2, revision: 3), setup: "later-setup")), .refused)
        let later = f.request(after: currentAnchor, generation: 2, revision: 3, priorSeal: currentSeal)
        guard case .committed = rebooted.withdraw(f.withdrawal(later, setup: "later-setup")) else { return XCTFail("Exact active seal must allow withdrawal") }
        XCTAssertFalse(f.admits(f.owner))
    }

    func testRenewalWithdrawalRefusesStaleForeignAndUnsafeRequests() throws {
        let f = try TransitionFixture()
        defer { f.remove() }
        let controller = f.controller
        let enrolled = try f.enroll(f.owner)
        let request = f.request(after: enrolled, revision: 1)
        for engine in [RenewalTransitions.EngineUse.live, .paused, .unknown] {
            f.world.withLock { $0.engine = engine }
            XCTAssertEqual(controller.withdraw(f.withdrawal(request, setup: f.setup)), .refused)
        }
        f.world.withLock {
            $0.engine = .idle
            $0.onDemand = false
        }
        XCTAssertEqual(controller.withdraw(f.withdrawal(request, setup: f.setup)), .refused)
        f.world.withLock {
            $0.onDemand = true
            $0.owner = .init(uid: f.owner.uid, incarnation: UUID())
        }
        XCTAssertEqual(controller.withdraw(f.withdrawal(request, setup: f.setup)), .refused)
        f.world.withLock { $0.owner = f.other }
        XCTAssertEqual(controller.withdraw(f.withdrawal(request, setup: f.setup)), .refused)
        f.world.withLock { $0.owner = nil }
        XCTAssertEqual(controller.withdraw(f.withdrawal(request, setup: f.setup)), .refused)
        f.world.withLock { $0.owner = f.owner }
        for seal in [RenewalTransitions.GlobalSeal.legacy, .unavailable, .verified(f.foreignSeal)] {
            f.world.withLock { $0.seal = seal }
            XCTAssertEqual(controller.withdraw(f.withdrawal(request, setup: f.setup)), .refused)
            XCTAssertEqual(f.world.withLock { $0.seal }, seal)
        }
        f.world.withLock { $0.seal = .missing }

        let wrongAnchor = RenewalLedger.Anchor(owner: enrolled.owner, operation: enrolled.operation,
            phase: enrolled.phase, journalDigest: Data(repeating: 1, count: 32))
        XCTAssertEqual(controller.withdraw(f.withdrawal(f.request(after: wrongAnchor, revision: 1), setup: f.setup)), .refused)
        XCTAssertEqual(controller.withdraw(f.withdrawal(f.request(after: enrolled, revision: 0), setup: f.setup)), .refused)
        XCTAssertEqual(controller.withdraw(f.withdrawal(f.request(after: enrolled, revision: 1, nonce: enrolled.operation.nonce), setup: f.setup)), .refused)
        XCTAssertEqual(controller.withdraw(f.withdrawal(f.request(after: enrolled, generation: 2, revision: 1), setup: f.setup)), .refused)
        XCTAssertEqual(controller.activate(request, setup: f.setup, replacement: f.bytes), .refused)
        f.world.withLock { $0.anchors[f.owner.uid] = nil }
        XCTAssertEqual(controller.withdraw(f.withdrawal(request, setup: f.setup)), .refused, "Unpaired journal")
        XCTAssertTrue(f.vault.write(RenewalLedger.name(for: f.owner.uid), nil))
        XCTAssertEqual(controller.withdraw(f.withdrawal(request, setup: f.setup)), .refused, "Both absent is not enrollment")
        XCTAssertEqual(f.events, [])
    }

    func testRenewalWithdrawalDefersPartialWrites() throws {
        for cut in [TransitionFixture.Point.anchorBefore, .anchorAfter, .anchorReadback, .setupAfterAnchor, .journalSync] {
            let f = try TransitionFixture()
            defer { f.remove() }
            let enrolled = try f.enroll(f.owner)
            let request = f.withdrawal(f.request(after: enrolled, revision: 1), setup: f.setup)
            f.resetEvents(cut)
            XCTAssertEqual(f.controller.withdraw(request), .uncertain, "\(cut)")
            XCTAssertFalse(f.events.contains(.invalidate(f.owner)), "\(cut)")
            XCTAssertFalse(f.admits(f.owner), "\(cut)")
            if cut == .anchorBefore {
                XCTAssertEqual(try f.protected(f.owner), .stable(enrolled))
                XCTAssertEqual(f.events, [.anchor])
                continue
            }
            guard case .withdrawing(let intent) = try f.protected(f.owner) else {
                return XCTFail("No durable blocking intent")
            }
            XCTAssertEqual(intent.binding.operation, request.operation.operation)
            XCTAssertEqual(f.ledger.read(f.owner), .unavailable)
            if cut == .journalSync {
                XCTAssertEqual(f.controller.withdraw(request), .uncertain, "Visible bytes alone cannot reconcile")
                XCTAssertFalse(f.events.contains(.invalidate(f.owner)))
            }
            f.resetEvents()
            if cut == .setupAfterAnchor {
                XCTAssertEqual(f.controller.withdraw(request), .refused)
                XCTAssertEqual(f.events, [])
                XCTAssertEqual(try f.protected(f.owner), .withdrawing(intent))
            } else {
                let receipt = RenewalTransitions.Receipt(owner: f.owner, operation: intent.target.operation, phase: .withdrawn)
                XCTAssertEqual(f.controller.withdraw(request), .reconciled(receipt), "\(cut)")
                let syncs: [TransitionFixture.Event] = cut == .journalSync ? [.sync] : [.sync, .sync]
                XCTAssertEqual(f.events, syncs + [.invalidate(f.owner), .anchor], "\(cut)")
                XCTAssertEqual(try f.protected(f.owner), .withdrawnClean(intent.binding))
            }
        }
    }

    func testRenewalActivationDefersBeforeFinalAnchor() throws {
        for cut in [TransitionFixture.Point.activationBefore, .activationAfter, .sealBefore, .sealAfter, .sealReadback,
                    .journalSync, .anchorBefore, .anchorAfter] {
            let f = try TransitionFixture()
            defer { f.remove() }
            let enrolled = try f.enroll(f.owner)
            guard case .committed = f.controller.withdraw(f.withdrawal(f.request(after: enrolled, revision: 1), setup: f.setup)) else {
                return XCTFail("Fixture withdrawal")
            }
            let prior = try f.anchor(f.owner)
            let request = f.request(after: prior, revision: 2)
            let receipt = RenewalTransitions.Receipt(owner: f.owner, operation: request.operation, phase: .active)
            f.resetEvents(cut)
            XCTAssertEqual(f.controller.activate(request, setup: f.setup, replacement: f.bytes), .uncertain, "\(cut)")
            XCTAssertFalse(f.events.contains(.invalidate(f.owner)))
            let controller = f.controller
            if cut == .anchorAfter {
                XCTAssertTrue(f.admits(f.owner), "Durably active despite lost reply")
                f.resetEvents()
                XCTAssertEqual(controller.activate(request, setup: f.setup, replacement: f.bytes), .reconciled(receipt))
                XCTAssertEqual(f.events, [.sync])
                continue
            }
            XCTAssertFalse(f.admits(f.owner), "\(cut)")
            if cut == .activationBefore {
                XCTAssertEqual(try f.protected(f.owner), .withdrawnClean(prior))
                XCTAssertEqual(f.events, [.anchor])
                f.resetEvents()
                XCTAssertEqual(controller.activate(request, setup: f.setup, replacement: f.bytes), .committed(receipt))
                XCTAssertEqual(f.events, [.anchor, .seal, .sync, .sync, .anchor])
                continue
            }
            guard case .activating(let intent) = try f.protected(f.owner) else {
                return XCTFail("Expected pending activation for \(cut)")
            }
            XCTAssertEqual(intent.predecessor, prior)
            XCTAssertEqual(f.ledger.read(f.owner), .unavailable)
            f.resetEvents()
            let result = controller.activate(request, setup: f.setup, replacement: f.bytes)
            switch cut {
            case .sealAfter:
                XCTAssertEqual(result, .reconciled(receipt))
                XCTAssertEqual(f.events, [.sync, .sync, .anchor], "Write the predecessor journal once")
            case .journalSync, .anchorBefore:
                XCTAssertEqual(result, .reconciled(receipt))
                XCTAssertEqual(f.events, [.sync, .anchor], "Verify an exact target without rewriting it")
            default:
                XCTAssertEqual(result, .uncertain)
                XCTAssertEqual(try f.protected(f.owner), .activating(intent))
                XCTAssertEqual(f.events, [], "Never attempt installation on retry")
            }
        }
    }

    func testRenewalActivationRechecksSealAndSetupBeforeAnchor() throws {
        do {
            let f = try TransitionFixture()
            defer { f.remove() }
            let enrolled = try f.enroll(f.owner)
            let withdrawal = f.withdrawal(f.request(after: enrolled, revision: 1), setup: f.setup)
            guard case .committed = f.controller.withdraw(withdrawal) else { return XCTFail("Fixture withdrawal") }
            let prior = try f.anchor(f.owner)
            let appeared = RenewalLedger.SealStamp(owner: f.owner, operation: enrolled.operation,
                setup: f.setup, bytes: f.bytes)
            f.world.withLock { $0.seal = .verified(appeared) }
            let badPrior = f.request(after: prior, revision: 2, priorSeal: appeared)
            f.resetEvents()
            XCTAssertEqual(f.controller.activate(badPrior, setup: f.setup, replacement: f.bytes), .refused,
                "The proposed seal matches the global slot but not the saved withdrawal")
            f.world.withLock { $0.seal = .missing }
            XCTAssertEqual(f.controller.activate(f.request(after: prior, revision: 2), setup: f.setup,
                replacement: f.bytes), .refused, "A return to absence cannot reuse the prior slot version")
            XCTAssertEqual(f.events, [])
        }

        for cut in [TransitionFixture.Point.foreignDuringJournal, .setupDuringJournal] {
            let f = try TransitionFixture()
            defer { f.remove() }
            let enrolled = try f.enroll(f.owner)
            let request = f.request(after: enrolled, revision: 1)
            guard case .committed = f.controller.withdraw(f.withdrawal(request, setup: f.setup)) else { return XCTFail("Fixture withdrawal") }

            let prior = try f.anchor(f.owner)
            f.resetEvents()
            let badPrior = f.request(after: prior, revision: 2, priorSeal: f.foreignSeal)
            XCTAssertEqual(f.controller.activate(badPrior, setup: f.setup, replacement: f.bytes), .refused)
            XCTAssertEqual(f.controller.activate(f.request(after: prior, revision: 1), setup: f.setup, replacement: f.bytes), .refused)
            XCTAssertEqual(f.controller.activate(f.request(after: prior, revision: 2, nonce: enrolled.operation.nonce),
                setup: f.setup, replacement: f.bytes), .refused)
            XCTAssertEqual(f.events, [])

            let activation = f.request(after: prior, revision: 2)
            f.resetEvents(cut)
            XCTAssertEqual(f.controller.activate(activation, setup: f.setup, replacement: f.bytes), .uncertain)
            XCTAssertEqual(f.events, [.anchor, .seal, .sync, .sync])
            guard case .activating(let intent) = try f.protected(f.owner) else { return XCTFail("Pending intent lost") }
            XCTAssertEqual(intent.predecessor, prior)
            XCTAssertFalse(f.admits(f.owner))
            if cut == .foreignDuringJournal { XCTAssertEqual(f.world.withLock { $0.seal }, .verified(f.foreignSeal)) }
            f.resetEvents()
            XCTAssertEqual(f.controller.activate(activation, setup: f.setup, replacement: f.bytes), .uncertain)
            XCTAssertTrue(f.events.isEmpty)
        }
    }

    func testRenewalRequiresExactStageInvalidationAfterInterruptedWithdrawal() throws {
        let f = try TransitionFixture()
        defer { f.remove() }
        let enrolled = try f.enroll(f.owner)
        let request = f.withdrawal(f.request(after: enrolled, revision: 1), setup: f.setup)
        let oldEpoch = f.staged.epoch(for: f.owner.uid)
        let old = try f.staged.stage("old", persist: true, uid: f.owner.uid, epoch: oldEpoch)
        let foreign = try f.staged.stage("foreign", persist: true, uid: f.other.uid,
                                         epoch: f.staged.epoch(for: f.other.uid))
        f.resetEvents(.invalidateBefore)
        XCTAssertEqual(f.controller.withdraw(request), .uncertain)
        guard case .withdrawing(let intent) = try f.protected(f.owner) else { return XCTFail("Expected pending intent") }
        let activation = f.request(after: intent.binding, revision: 2)
        XCTAssertEqual(f.events, [.anchor, .sync, .sync, .invalidate(f.owner)])
        XCTAssertEqual(f.staged.epoch(for: f.owner.uid), oldEpoch)

        let rebooted = f.controller
        f.resetEvents(.invalidateBefore)
        XCTAssertEqual(rebooted.withdraw(request), .uncertain)
        XCTAssertEqual(rebooted.activate(activation, setup: f.setup, replacement: f.bytes), .refused)
        XCTAssertEqual(f.events, [.sync, .invalidate(f.owner)])
        f.world.withLock {
            $0.invalidated[f.owner.uid] = .init(owner: f.owner, operation: enrolled.operation)
        }
        f.resetEvents()
        XCTAssertEqual(rebooted.activate(activation, setup: f.setup, replacement: f.bytes), .refused)
        XCTAssertEqual(f.events, [], "A fence from another generation cannot install a seal")

        let withdrawn = RenewalTransitions.Receipt(owner: f.owner, operation: request.operation.operation, phase: .withdrawn)
        XCTAssertEqual(rebooted.withdraw(request), .reconciled(withdrawn))
        XCTAssertEqual(f.events, [.sync, .invalidate(f.owner), .anchor], "Only the final CAS writes")
        XCTAssertNil(f.staged.take(old.token))
        XCTAssertNotNil(f.staged.take(foreign.token))
        let active = RenewalTransitions.Receipt(owner: f.owner, operation: activation.operation, phase: .active)
        XCTAssertEqual(rebooted.activate(activation, setup: f.setup, replacement: f.bytes), .committed(active))

        f.resetEvents()
        let stage = f.world.withLock { $0.invalidated.removeValue(forKey: f.owner.uid) }
        XCTAssertEqual(rebooted.activate(activation, setup: f.setup, replacement: f.bytes), .uncertain)
        XCTAssertEqual(f.events, [.sync], "An active receipt never clears new stages")
        f.world.withLock { $0.invalidated[f.owner.uid] = stage }
        f.resetEvents()
        XCTAssertEqual(rebooted.activate(activation, setup: f.setup, replacement: f.bytes), .reconciled(active))
        XCTAssertEqual(f.events, [.sync])
    }

    func testRenewalRechecksEligibilityAfterStageOperations() throws {
        do {
            let f = try TransitionFixture()
            defer { f.remove() }
            let enrolled = try f.enroll(f.owner)
            let request = f.withdrawal(f.request(after: enrolled, revision: 1), setup: f.setup)
            f.resetEvents(.liveAfterInvalidation)
            XCTAssertEqual(f.controller.withdraw(request), .uncertain)
            XCTAssertEqual(f.events, [.anchor, .sync, .sync, .invalidate(f.owner)])
            f.world.withLock { $0.engine = .idle }
            f.resetEvents()
            XCTAssertEqual(f.controller.withdraw(request), .refused)
            XCTAssertEqual(f.events, [])
        }

        for edit in [TransitionFixture.Point.liveOnStageCheck, .demandOnStageCheck, .ownerOnStageCheck] {
            let f = try TransitionFixture()
            defer { f.remove() }
            let enrolled = try f.enroll(f.owner)
            let request = f.withdrawal(f.request(after: enrolled, revision: 1), setup: f.setup)
            let controller = f.controller
            guard case .committed = controller.withdraw(request) else { return XCTFail("Fixture withdrawal") }
            let prior = try f.anchor(f.owner)
            let activation = f.request(after: prior, revision: 2)
            f.resetEvents(edit)
            XCTAssertEqual(controller.activate(activation, setup: f.setup, replacement: f.bytes), .refused, "\(edit)")
            XCTAssertEqual(f.events, [], "No intent or seal write after stage verification lost eligibility")
            f.world.withLock {
                $0.owner = f.owner
                $0.engine = .idle
                $0.onDemand = true
            }
            f.resetEvents()
            XCTAssertEqual(controller.withdraw(request), .refused, "A clean replay cannot ignore an eligibility change")
            XCTAssertEqual(controller.activate(activation, setup: f.setup, replacement: f.bytes), .refused)
            XCTAssertEqual(try f.protected(f.owner), .withdrawnClean(prior))
            XCTAssertEqual(f.events, [])
        }
    }

    func testRenewalTransitionsKeepAnotherUsersSeal() throws {
        let f = try TransitionFixture()
        defer { f.remove() }
        let first = try f.enroll(f.owner), second = try f.enroll(f.other)
        let controller = f.controller
        guard case .committed = controller.withdraw(f.withdrawal(f.request(after: first, revision: 1), setup: f.setup)) else {
            return XCTFail("First withdrawal")
        }
        f.world.withLock { $0.owner = f.other }
        guard case .committed = controller.withdraw(f.withdrawal(f.request(after: second, revision: 1), setup: f.setup)) else {
            return XCTFail("Second withdrawal")
        }
        let one = f.request(after: try f.anchor(f.owner), revision: 2)
        let two = f.request(after: try f.anchor(f.other), revision: 2)
        guard case .committed = controller.activate(two, setup: f.setup, replacement: f.bytes) else {
            return XCTFail("Second user's activation")
        }
        let foreign = f.world.withLock { $0.seal }
        f.world.withLock { $0.owner = f.owner }
        f.resetEvents()
        XCTAssertEqual(controller.activate(one, setup: f.setup, replacement: f.bytes), .refused)
        XCTAssertEqual(f.events, [])
        XCTAssertEqual(f.world.withLock { $0.seal }, foreign)
        XCTAssertTrue(f.admits(f.other))
        XCTAssertFalse(f.admits(f.owner))
    }

    func testWithdrawalResumesExactDurableIntent() throws {
        for cut in [TransitionFixture.Point.cleanBefore, .cleanAfter, .stageProofLostOnClean] {
            let f = try TransitionFixture()
            defer { f.remove() }
            let enrolled = try f.enroll(f.owner)
            let request = f.withdrawal(f.request(after: enrolled, revision: 1), setup: f.setup)
            f.resetEvents(cut)
            XCTAssertEqual(f.controller.withdraw(request), .uncertain)
            XCTAssertEqual(f.events, [.anchor, .sync, .sync, .invalidate(f.owner), .anchor])
            XCTAssertThrowsError(try f.staged.stage("late old", persist: true, uid: f.owner.uid, epoch: 0))
            let fresh = try f.staged.stage("newer", persist: true, uid: f.owner.uid, epoch: f.staged.epoch(for: f.owner.uid))
            let anchor = try f.anchor(f.owner)
            let name = RenewalLedger.name(for: f.owner.uid)
            let bytes = try XCTUnwrap(f.vault.open(name))
            f.resetEvents()
            let receipt = RenewalTransitions.Receipt(owner: f.owner, operation: request.operation.operation, phase: .withdrawn)
            let resumed: RenewalTransitions.Result = cut == .stageProofLostOnClean ? .uncertain : .reconciled(receipt)
            XCTAssertEqual(f.controller.withdraw(request), resumed)
            XCTAssertEqual(try f.protected(f.owner), .withdrawnClean(anchor))
            if cut == .stageProofLostOnClean {
                XCTAssertEqual(f.controller.activate(f.request(after: anchor, revision: 2), setup: f.setup,
                    replacement: f.bytes), .refused, "Lost proof after the clean CAS still bars seal installation")
            }
            XCTAssertEqual(try f.vault.open(name), bytes)
            XCTAssertEqual(f.events, cut == .cleanBefore ? [.sync, .anchor] : [.sync])
            XCTAssertNotNil(f.staged.take(fresh.token), "An exact resumed withdrawal cannot clear newer stages")
        }
    }

    func testWithdrawalRefusesChangedContinuity() throws {
        enum Drift: CaseIterable { case setup, eligibility, owner, absentAgain, unavailable, foreign, journalMissing, journalOther }
        for change in Drift.allCases {
            let f = try TransitionFixture()
            defer { f.remove() }
            let enrolled = try f.enroll(f.owner)
            let call = f.request(after: enrolled, revision: 1)
            let request = f.withdrawal(call, setup: f.setup)
            f.resetEvents(.invalidateBefore)
            XCTAssertEqual(f.controller.withdraw(request), .uncertain)
            guard case .withdrawing(let intent) = try f.protected(f.owner) else { return XCTFail("Expected pending fence") }
            let name = RenewalLedger.name(for: f.owner.uid)
            f.resetEvents()
            switch change {
            case .setup:
                f.world.withLock { $0.setup = "different-setup" }
            case .eligibility:
                f.world.withLock { $0.onDemand = false }
                f.world.withLock { $0.onDemand = true }
            case .owner:
                f.world.withLock { $0.owner = .init(uid: f.owner.uid, incarnation: UUID()) }
                f.world.withLock { $0.owner = f.owner }
            case .absentAgain:
                f.world.withLock { $0.seal = .verified(f.foreignSeal) }
                f.world.withLock { $0.seal = .missing }
            case .unavailable:
                f.world.withLock { $0.seal = .unavailable }
            case .foreign:
                f.world.withLock { $0.seal = .verified(f.foreignSeal) }
            case .journalMissing:
                XCTAssertTrue(f.vault.write(name, nil))
            case .journalOther:
                XCTAssertTrue(f.vault.write(name, intent.targetBytes + Data([0x20])))
                f.resetEvents()
            }
            let unchanged = try f.vault.open(name)
            let seal = f.world.withLock { $0.seal }
            let currentSetup = f.world.withLock { $0.setup }
            let expected: RenewalTransitions.Result = change == .journalMissing || change == .journalOther
                ? .uncertain : .refused
            let rebooted = f.controller
            XCTAssertEqual(rebooted.withdraw(request), expected, "\(change)")
            XCTAssertEqual(rebooted.withdraw(f.withdrawal(call, setup: currentSetup)), expected, "\(change)")
            XCTAssertEqual(rebooted.activate(f.request(after: intent.binding, revision: 2), setup: currentSetup,
                                               replacement: f.bytes), .refused, "\(change)")
            XCTAssertEqual(f.events, [], "\(change)")
            XCTAssertEqual(try f.protected(f.owner), .withdrawing(intent))
            XCTAssertEqual(try f.vault.open(name), unchanged)
            XCTAssertEqual(f.world.withLock { $0.seal }, seal)
        }
    }

    func testWithdrawalResumesAcrossControllersWithoutAllowingStaleCommit() async throws {
        let f = try TransitionFixture()
        defer { f.remove() }
        let enrolled = try f.enroll(f.owner)
        let request = f.withdrawal(f.request(after: enrolled, revision: 1), setup: f.setup)
        let older = f.controller, newer = f.controller
        f.resetEvents(.anchorAfter)
        XCTAssertEqual(older.withdraw(request), .uncertain)
        let wake = AsyncStream<Void>.makeStream()
        let stale = Task.detached {
            for await _ in wake.stream { return older.withdraw(request) }
            return RenewalTransitions.Result.uncertain
        }
        defer {
            wake.continuation.finish()
            stale.cancel()
        }

        f.resetEvents()
        let receipt = RenewalTransitions.Receipt(owner: f.owner, operation: request.operation.operation, phase: .withdrawn)
        XCTAssertEqual(newer.withdraw(request), .reconciled(receipt))
        XCTAssertEqual(f.events, [.sync, .sync, .invalidate(f.owner), .anchor], "Only one forward journal replacement")
        let clean = try f.anchor(f.owner)
        guard case .committed = newer.activate(f.request(after: clean, revision: 2), setup: f.setup, replacement: f.bytes)
        else { return XCTFail("Fixture activation") }
        XCTAssertTrue(f.admits(f.owner))
        guard case .verified(let active, let journal) = f.ledger.read(f.owner) else { return XCTFail("Expected active pair") }
        let next = f.withdrawal(f.request(after: active, generation: 2, revision: 3, priorSeal: journal.activeSeal), setup: f.setup)
        f.resetEvents(.anchorAfter)
        XCTAssertEqual(newer.withdraw(next), .uncertain)
        let protected = try f.protected(f.owner)
        let name = RenewalLedger.name(for: f.owner.uid)
        let bytes = try f.vault.open(name)
        XCTAssertFalse(f.admits(f.owner), "The durable floor bars the old seal before the journal changes")

        f.resetEvents()
        wake.continuation.yield(())
        let staleResult = await stale.value
        XCTAssertEqual(staleResult, .refused)
        XCTAssertEqual(f.events, [])
        XCTAssertEqual(try f.protected(f.owner), protected)
        XCTAssertEqual(try f.vault.open(name), bytes)
        let nextReceipt = RenewalTransitions.Receipt(owner: f.owner, operation: next.operation.operation, phase: .withdrawn)
        XCTAssertEqual(newer.withdraw(next), .reconciled(nextReceipt))
        XCTAssertEqual(f.events, [.sync, .sync, .invalidate(f.owner), .anchor])
    }

    func testWithdrawalLosingCASCannotWriteDespiteUnchangedEvidence() throws {
        let f = try TransitionFixture()
        defer { f.remove() }
        let enrolled = try f.enroll(f.owner)
        let older = f.controller, newer = f.controller
        let attempted = f.withdrawal(f.request(after: enrolled, revision: 1), setup: f.setup)
        let winning = f.withdrawal(f.request(after: enrolled, revision: 2), setup: f.setup)
        XCTAssertEqual(attempted.proof, winning.proof)
        let target = RenewalLedger.Journal(format: 1, owner: f.owner, operation: winning.operation.operation,
            phase: .withdrawn, priorAnchor: enrolled, priorSeal: nil, activeSeal: nil,
            withdrawalSetup: f.setup, withdrawalProof: winning.proof)
        let targetBytes = try RenewalLedger.encode(target)
        let binding = RenewalLedger.Anchor.binding(target, bytes: targetBytes)
        let intent = RenewalLedger.WithdrawalIntent(predecessor: enrolled, target: target, targetBytes: targetBytes,
                                                     binding: binding)
        let file = RenewalLedger.name(for: f.owner.uid)
        let original = try f.vault.open(file)
        let oldStage = try f.staged.stage("old", persist: true, uid: f.owner.uid, epoch: 0)

        f.world.withLock { $0.competingAnchor = .withdrawing(intent) }
        XCTAssertEqual(older.withdraw(attempted), .uncertain)
        XCTAssertEqual(try f.protected(f.owner), .withdrawing(intent))
        XCTAssertEqual(f.events, [.anchor])
        XCTAssertEqual(try f.vault.open(file), original)
        XCTAssertEqual(f.staged.epoch(for: f.owner.uid), 0)

        f.resetEvents()
        XCTAssertEqual(older.withdraw(attempted), .refused)
        XCTAssertEqual(f.withdrawal(attempted.operation, setup: f.setup).proof, attempted.proof)
        XCTAssertEqual(f.events, [])
        XCTAssertEqual(try f.vault.open(file), original)
        let receipt = RenewalTransitions.Receipt(owner: f.owner, operation: winning.operation.operation, phase: .withdrawn)
        XCTAssertEqual(newer.withdraw(winning), .reconciled(receipt))
        XCTAssertEqual(f.events, [.sync, .sync, .invalidate(f.owner), .anchor])
        XCTAssertNil(f.staged.take(oldStage.token))
    }

    func testWithdrawalRejectsCorruptIntentOrWrongRequest() throws {
        let f = try TransitionFixture()
        defer { f.remove() }
        let enrolled = try f.enroll(f.owner)
        let request = f.withdrawal(f.request(after: enrolled, revision: 1), setup: f.setup)
        f.resetEvents(.anchorAfter)
        XCTAssertEqual(f.controller.withdraw(request), .uncertain)
        guard case .withdrawing(let intent) = try f.protected(f.owner) else { return XCTFail("Expected pending intent") }
        let file = RenewalLedger.name(for: f.owner.uid)
        let original = try f.vault.open(file)
        let wrongBinding = RenewalLedger.Anchor(owner: intent.binding.owner, operation: intent.binding.operation,
            phase: intent.binding.phase, journalDigest: Data(repeating: 0, count: 32))
        let extraBytes = intent.targetBytes + Data([0x20])
        let corrupt = [
            RenewalLedger.WithdrawalIntent(predecessor: enrolled, target: intent.target, targetBytes: intent.targetBytes,
                                           binding: wrongBinding),
            RenewalLedger.WithdrawalIntent(predecessor: enrolled, target: intent.target, targetBytes: extraBytes,
                                           binding: .binding(intent.target, bytes: extraBytes)),
        ]

        f.resetEvents()
        for bad in corrupt {
            f.world.withLock { $0.anchors[f.owner.uid] = .withdrawing(bad) }
            XCTAssertEqual(f.controller.withdraw(request), .refused)
            XCTAssertEqual(try f.protected(f.owner), .withdrawing(bad))
            XCTAssertEqual(f.events, [])
            XCTAssertEqual(try f.vault.open(file), original)
        }

        f.world.withLock { $0.anchors[f.owner.uid] = .withdrawing(intent) }
        let wrongPrior = RenewalLedger.Anchor(owner: enrolled.owner, operation: enrolled.operation,
            phase: enrolled.phase, journalDigest: Data(repeating: 0, count: 32))
        let wrong = RenewalTransitions.WithdrawalRequest(
            operation: .init(owner: f.owner, expected: wrongPrior, operation: request.operation.operation, priorSeal: nil),
            setup: request.setup, proof: request.proof)
        XCTAssertEqual(f.controller.withdraw(wrong), .refused)

        let reused = RenewalLedger.Owner(uid: f.owner.uid, incarnation: UUID())
        let reusedPrior = RenewalLedger.Anchor(owner: reused, operation: enrolled.operation, phase: enrolled.phase,
                                                journalDigest: enrolled.journalDigest)
        f.world.withLock { $0.owner = reused }
        let otherCall = RenewalTransitions.Request(owner: reused, expected: reusedPrior,
            operation: request.operation.operation, priorSeal: nil)
        XCTAssertEqual(f.controller.withdraw(f.withdrawal(otherCall, setup: f.setup)), .refused)
        XCTAssertEqual(try f.protected(f.owner), .withdrawing(intent))
        XCTAssertEqual(try f.vault.open(file), original)
        XCTAssertEqual(f.events, [])
    }

    func testActivationResumesOnlyAnExactInstalledSeal() throws {
        for cut in [TransitionFixture.Point.sealAfter, .journalSync] {
            let f = try TransitionFixture()
            defer { f.remove() }
            let enrolled = try f.enroll(f.owner)
            let withdrawal = f.withdrawal(f.request(after: enrolled, revision: 1), setup: f.setup)
            guard case .committed = f.controller.withdraw(withdrawal) else { return XCTFail("Fixture withdrawal") }
            let prior = try f.anchor(f.owner)
            let request = f.request(after: prior, revision: 2)
            let file = RenewalLedger.name(for: f.owner.uid)
            let before = try f.vault.open(file)
            f.resetEvents(cut)
            XCTAssertEqual(f.controller.activate(request, setup: f.setup, replacement: f.bytes), .uncertain)
            guard case .activating(let intent) = try f.protected(f.owner) else { return XCTFail("No pending intent") }
            XCTAssertEqual(intent.target.activeSeal?.content, RenewalLedger.digest(f.bytes))
            XCTAssertEqual(intent.target.activationProof?.targetSlot, f.world.withLock { $0.slot })
            XCTAssertEqual(try f.vault.open(file), cut == .sealAfter ? before : intent.targetBytes)
            XCTAssertFalse(f.admits(f.owner))

            f.resetEvents()
            let alternate = f.request(after: prior, revision: 3)
            let rebooted = f.controller
            XCTAssertEqual(rebooted.activate(alternate, setup: f.setup, replacement: f.bytes), .refused)
            XCTAssertEqual(rebooted.activate(request, setup: f.setup, replacement: f.bytes + Data([1])), .refused)
            XCTAssertEqual(f.events, [])
            let active = RenewalTransitions.Receipt(owner: f.owner, operation: request.operation, phase: .active)
            XCTAssertEqual(rebooted.activate(request, setup: f.setup, replacement: f.bytes), .reconciled(active))
            XCTAssertEqual(f.events, cut == .sealAfter ? [.sync, .sync, .anchor] : [.sync, .anchor])
            XCTAssertEqual(try f.protected(f.owner), .stable(intent.binding))
            XCTAssertEqual(try f.vault.open(file), intent.targetBytes)
            XCTAssertTrue(f.admits(f.owner))

            f.resetEvents()
            f.world.withLock {
                // A later restore of the same stamp cannot recover the old durable slot version.
                let restored = $0.seal
                $0.seal = .missing
                $0.seal = restored
            }
            XCTAssertEqual(rebooted.activate(request, setup: f.setup, replacement: f.bytes), .refused)
            XCTAssertFalse(f.admits(f.owner))
            XCTAssertEqual(f.events, [])
        }
    }

    func testActivationRejectsChangedContinuityAndRestoredSlot() throws {
        enum Drift: CaseIterable { case setup, eligibility, owner, stages, slot, foreign, inaccessible, journalMissing, journalOther }
        for change in Drift.allCases {
            let f = try TransitionFixture()
            defer { f.remove() }
            let enrolled = try f.enroll(f.owner)
            guard case .committed = f.controller.withdraw(f.withdrawal(f.request(after: enrolled, revision: 1), setup: f.setup)) else {
                return XCTFail("Fixture withdrawal")
            }
            let prior = try f.anchor(f.owner)
            let activation = f.request(after: prior, revision: 2)
            f.resetEvents(.sealAfter)
            XCTAssertEqual(f.controller.activate(activation, setup: f.setup, replacement: f.bytes), .uncertain)
            guard case .activating(let intent) = try f.protected(f.owner) else { return XCTFail("Expected pending activation") }
            let file = RenewalLedger.name(for: f.owner.uid)
            f.resetEvents()
            switch change {
            case .setup: f.world.withLock { $0.setup = "edited-setup" }
            case .eligibility:
                f.world.withLock { $0.onDemand = false }
                f.world.withLock { $0.onDemand = true }
            case .owner:
                f.world.withLock { $0.owner = .init(uid: f.owner.uid, incarnation: UUID()) }
                f.world.withLock { $0.owner = f.owner }
            case .stages: f.world.withLock { $0.invalidated = [:] }
            case .slot: f.world.withLock {
                let restored = $0.seal
                $0.seal = .missing
                $0.seal = restored
            }
            case .foreign: f.world.withLock { $0.seal = .verified(f.foreignSeal) }
            case .inaccessible: f.world.withLock { $0.seal = .unavailable }
            case .journalMissing: XCTAssertTrue(f.vault.write(file, nil))
            case .journalOther:
                XCTAssertTrue(f.vault.write(file, intent.targetBytes + Data([0x20])))
                f.resetEvents()
            }
            let bytes = try f.vault.open(file)
            let slot = f.world.withLock { $0.slot }
            let rebooted = f.controller
            XCTAssertEqual(rebooted.activate(activation, setup: f.setup, replacement: f.bytes), .uncertain, "\(change)")
            XCTAssertEqual(f.events, [])
            XCTAssertEqual(try f.protected(f.owner), .activating(intent))
            XCTAssertEqual(try f.vault.open(file), bytes)
            XCTAssertEqual(f.world.withLock { $0.slot }, slot)
            XCTAssertFalse(f.admits(f.owner))
        }
    }

    func testActivationRefusesEligibilityChangeBeforeIntent() throws {
        for engineChanges in [true, false] {
            let f = try TransitionFixture()
            defer { f.remove() }
            let enrolled = try f.enroll(f.owner)
            let withdrawal = f.withdrawal(f.request(after: enrolled, revision: 1), setup: f.setup)
            guard case .committed = f.controller.withdraw(withdrawal) else { return XCTFail("Fixture withdrawal") }
            let prior = try f.anchor(f.owner)
            let activation = f.request(after: prior, revision: 2)
            f.world.withLock {
                if engineChanges { $0.engine = .live; $0.engine = .idle }
                else { $0.onDemand = false; $0.onDemand = true }
            }
            f.resetEvents()
            XCTAssertEqual(f.world.withLock { $0.setup }, f.setup)
            XCTAssertEqual(f.world.withLock { $0.slot }, withdrawal.proof.sealSlot)
            XCTAssertNotEqual(f.world.withLock { $0.eligibility }, withdrawal.proof.eligibility)
            XCTAssertEqual(f.controller.activate(activation, setup: f.setup, replacement: f.bytes), .refused)
            XCTAssertEqual(try f.protected(f.owner), .withdrawnClean(prior))
            XCTAssertEqual(f.events, [], "Current idle evidence cannot rebind the old withdrawal")
        }
    }

    func testActivationTwoControllersInstallOnce() throws {
        let f = try TransitionFixture()
        defer { f.remove() }
        let enrolled = try f.enroll(f.owner)
        guard case .committed = f.controller.withdraw(f.withdrawal(f.request(after: enrolled, revision: 1), setup: f.setup)) else {
            return XCTFail("Fixture withdrawal")
        }
        let request = f.request(after: try f.anchor(f.owner), revision: 2)
        let hold = TransitionFixture.InstallHold()
        f.installHold.withLock { $0 = hold }
        f.resetEvents()
        let older = f.controller, newer = f.controller
        let first = Mutex<RenewalTransitions.Result?>(nil), second = Mutex<RenewalTransitions.Result?>(nil)
        let firstDone = DispatchSemaphore(value: 0), secondDone = DispatchSemaphore(value: 0)
        let secondStarted = DispatchSemaphore(value: 0)
        defer { hold.release.signal() }
        Thread.detachNewThread {
            let result = older.activate(request, setup: f.setup, replacement: f.bytes)
            first.withLock { $0 = result }
            firstDone.signal()
        }
        guard hold.entered.wait(timeout: .now() + .seconds(5)) == .success else { return XCTFail("Install did not reach its hold") }
        Thread.detachNewThread {
            secondStarted.signal()
            let result = newer.activate(request, setup: f.setup, replacement: f.bytes)
            second.withLock { $0 = result }
            secondDone.signal()
        }
        guard secondStarted.wait(timeout: .now() + .seconds(5)) == .success else { return XCTFail("Contender did not start") }
        let early = secondDone.wait(timeout: .now() + .milliseconds(150))
        XCTAssertEqual(early, .timedOut, "The second controller is held by the first controller's gate")
        hold.release.signal()
        guard firstDone.wait(timeout: .now() + .seconds(5)) == .success else { return XCTFail("First controller did not finish") }
        if early == .timedOut {
            guard secondDone.wait(timeout: .now() + .seconds(5)) == .success else { return XCTFail("Second controller did not finish") }
        }
        let receipt = RenewalTransitions.Receipt(owner: f.owner, operation: request.operation, phase: .active)
        XCTAssertEqual(first.withLock { $0 }, .committed(receipt))
        XCTAssertEqual(second.withLock { $0 }, .reconciled(receipt))
        XCTAssertEqual(f.events, [.anchor, .seal, .sync, .sync, .anchor, .sync])
        XCTAssertTrue(f.admits(f.owner))
    }

    func testActivatingCASLossLeavesDifferentWinnerUntouched() throws {
        let f = try TransitionFixture()
        defer { f.remove() }
        let enrolled = try f.enroll(f.owner)
        let controller = f.controller
        guard case .committed = controller.withdraw(f.withdrawal(f.request(after: enrolled, revision: 1), setup: f.setup)) else {
            return XCTFail("Fixture withdrawal")
        }
        let prior = try f.anchor(f.owner)
        let losing = f.request(after: prior, revision: 2), winning = f.request(after: prior, revision: 3)
        let winnerBytes = f.bytes + Data([1])
        let winner = try f.proposedActivation(winning, replacement: winnerBytes)
        let proof = try XCTUnwrap(winner.target.activationProof)
        let stamp = try XCTUnwrap(winner.target.activeSeal)
        let file = RenewalLedger.name(for: f.owner.uid)
        let before = try f.vault.open(file)
        f.resetEvents()
        f.world.withLock { $0.competingAnchor = .activating(winner) }

        XCTAssertEqual(controller.activate(losing, setup: f.setup, replacement: f.bytes), .uncertain)
        XCTAssertEqual(f.events, [.anchor])
        XCTAssertEqual(f.world.withLock { $0.slot }, proof.priorSlot)
        XCTAssertEqual(f.world.withLock { $0.owner }, f.owner)
        XCTAssertEqual(f.world.withLock { $0.seal }, .missing)
        XCTAssertEqual(try f.protected(f.owner), .activating(winner))
        XCTAssertEqual(try f.vault.open(file), before)

        f.resetEvents()
        let rebooted = f.controller
        XCTAssertEqual(rebooted.activate(losing, setup: f.setup, replacement: f.bytes), .refused)
        XCTAssertEqual(rebooted.activate(winning, setup: f.setup, replacement: winnerBytes), .uncertain)
        XCTAssertEqual(f.events, [], "Neither replay can write a seal")

        // The fake independent winner's original attempt installed its exact target.
        f.world.withLock { $0.seal = .verified(stamp) }
        XCTAssertEqual(f.world.withLock { $0.slot }, proof.targetSlot)
        XCTAssertEqual(f.ledger.read(f.owner), .unavailable)
        let receipt = RenewalTransitions.Receipt(owner: f.owner, operation: winning.operation, phase: .active)
        XCTAssertEqual(rebooted.activate(winning, setup: f.setup, replacement: winnerBytes), .reconciled(receipt))
        XCTAssertEqual(f.events, [.sync, .sync, .anchor])
        XCTAssertTrue(f.ledger.matchesActiveSeal(owner: f.owner, setup: f.setup, seal: stamp, bytes: winnerBytes,
                                                 slotVersion: f.world.withLock { $0.slot }))
    }

    func testStableCASLossDoesNotRollBackSealJournalOrCompetingAnchor() throws {
        let f = try TransitionFixture()
        defer { f.remove() }
        let enrolled = try f.enroll(f.owner)
        let controller = f.controller
        guard case .committed = controller.withdraw(f.withdrawal(f.request(after: enrolled, revision: 1), setup: f.setup)) else {
            return XCTFail("Fixture withdrawal")
        }
        let prior = try f.anchor(f.owner)
        let losing = f.request(after: prior, revision: 2), winning = f.request(after: prior, revision: 3)
        let losingTarget = try f.proposedActivation(losing, replacement: f.bytes)
        let winnerBytes = f.bytes + Data([1])
        let winner = try f.proposedActivation(winning, replacement: winnerBytes)
        let losingStamp = try XCTUnwrap(losingTarget.target.activeSeal)
        let slot = try XCTUnwrap(losingTarget.target.activationProof).targetSlot
        let file = RenewalLedger.name(for: f.owner.uid)
        f.resetEvents()
        // A fault in the independent anchor can return a competing stable record without
        // a matching seal/journal. Its state is ambiguous and must remain closed.
        f.world.withLock { $0.competingAnchor = .stable(winner.binding) }
        XCTAssertEqual(controller.activate(losing, setup: f.setup, replacement: f.bytes), .uncertain)
        XCTAssertEqual(f.events, [.anchor, .seal, .sync, .sync, .anchor])
        XCTAssertEqual(try f.protected(f.owner), .stable(winner.binding))
        XCTAssertEqual(try f.vault.open(file), losingTarget.targetBytes)
        XCTAssertEqual(f.world.withLock { $0.seal }, .verified(losingStamp))
        XCTAssertEqual(f.world.withLock { $0.slot }, slot)
        XCTAssertEqual(f.world.withLock { $0.owner }, f.owner)

        f.resetEvents()
        let rebooted = f.controller
        XCTAssertEqual(rebooted.activate(losing, setup: f.setup, replacement: f.bytes), .refused)
        XCTAssertEqual(rebooted.activate(winning, setup: f.setup, replacement: winnerBytes), .refused)
        XCTAssertEqual(f.ledger.read(f.owner), .unavailable)
        XCTAssertFalse(f.admits(f.owner))
        XCTAssertFalse(f.ledger.matchesActiveSeal(owner: f.owner, setup: f.setup, seal: winner.target.activeSeal,
                                                  bytes: winnerBytes, slotVersion: slot))
        XCTAssertEqual(f.events, [], "No rollback, duplicate seal write or generic repair")
        XCTAssertEqual(try f.protected(f.owner), .stable(winner.binding))
        XCTAssertEqual(try f.vault.open(file), losingTarget.targetBytes)
        XCTAssertEqual(f.world.withLock { $0.seal }, .verified(losingStamp))
        XCTAssertEqual(f.world.withLock { $0.slot }, slot)
        XCTAssertEqual(f.world.withLock { $0.owner }, f.owner)
    }

    /// 16 Dec live: a completion macOS never calls (a stop during a start) must not block for good.
    func testACompletionThatNeverComesIsAbortedOrTimesOut() {
        let aborted = CompletionWait()
        DispatchQueue.global().asyncAfter(deadline: .now() + .milliseconds(50)) { aborted.abort() }
        let start = DispatchTime.now()
        XCTAssertThrowsError(try aborted.wait(timeout: .seconds(30))) { XCTAssertTrue($0 is CompletionWait.Aborted) }
        XCTAssertLessThan(DispatchTime.now().uptimeNanoseconds - start.uptimeNanoseconds, 2_000_000_000)

        let silent = CompletionWait()
        XCTAssertThrowsError(try silent.wait(timeout: .milliseconds(100))) { XCTAssertTrue($0 is CompletionWait.TimedOut) }

        let ok = CompletionWait()
        ok.complete(nil)
        XCTAssertNoThrow(try ok.wait(timeout: .seconds(1)))
        ok.abort()
        XCTAssertNoThrow(try ok.wait(timeout: .seconds(1)), "a late abort doesn't undo a completion")

    }
}
