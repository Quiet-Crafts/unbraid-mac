import CryptoKit
import Synchronization
import XCTest

@MainActor
final class IvpnRenewalTests: XCTestCase {
    private static let now: Int64 = 10 * 86_400_000
    private static let wireGuard = WgKeys.generate()
    nonisolated private static let nextPSK = Data(repeating: 3, count: 32).base64EncodedString()
    private static let candidate = Ivpn.Pending(privateKey: wireGuard.privateKey, publicKey: wireGuard.publicKey,
                                                kemPublic: "fake-kem-public", kemPrivate: "fake-kem-private")
    private static let original = Ivpn.Account(accountId: "fake-ivpn-account", sessionToken: "fake-session-token",
                                               privateKey: WgKeys.generate().privateKey, ipAddress: "10.0.0.2",
                                               psk: Data(repeating: 2, count: 32).base64EncodedString(), keyAt: 0)

    private static func reply(_ http: Int, _ body: String) -> Ivpn.RenewalReply {
        .response(status: http, body: Data(body.utf8))
    }

    private let good = IvpnRenewalTests.reply(200, #"{"status":200,"ip_address":"10.0.0.3/24","kem_cipher1":"fake-cipher"}"#)
    private let invalid = IvpnRenewalTests.reply(422, #"{"status":422}"#)
    private let refusal = IvpnRenewalTests.reply(409, #"{"status":200}"#)
    private let unusable = IvpnRenewalTests.reply(200, #"{"status":200}"#)
    private let unacknowledged = IvpnRenewalTests.reply(200, #"{}"#)

    private struct FakeKyber: Ivpn.Kyber {
        func keyPair() throws -> (public: String, private: String) { ("fake-kem-public", "fake-kem-private") }
        func psk(private key: String, cipher: String) throws -> String {
            switch (key, cipher) {
            case ("fake-kem-private", "fake-cipher"): IvpnRenewalTests.nextPSK
            case ("fake-kem-private", "fake-short-cipher"): Data([1]).base64EncodedString()
            default: throw Fail("fake invalid KEM")
            }
        }
    }

    // T1
    func testClassifierMatchesAndroidReplyTable() {
        func classify(_ reply: Ivpn.RenewalReply) -> Ivpn.RenewalOutcome {
            Ivpn.renewalOutcome(reply, account: Self.original, candidate: Self.candidate, kyber: FakeKyber(), now: Self.now)
        }
        var expected = Self.original
        expected.privateKey = Self.candidate.privateKey
        expected.psk = Self.nextPSK
        expected.keyAt = Self.now
        expected.ipAddress = "10.0.0.3"
        XCTAssertEqual(classify(good), .success(expected))
        expected.ipAddress = Self.original.ipAddress
        XCTAssertEqual(classify(Self.reply(200, #"{"kem_cipher1":"fake-cipher"}"#)), .lostReply)
        XCTAssertEqual(classify(Self.reply(200, #"{"status":200,"ip_address":null,"kem_cipher1":"fake-cipher"}"#)), .success(expected))
        XCTAssertEqual(classify(.noReply), .lostReply)
        for (http, body, outcome) in [
            (422, #"{}"#, Ivpn.RenewalOutcome.permanentRefusal(discardable: false)),
            (422, #"{"status":422}"#, .permanentRefusal(discardable: true)),
            (400, #"{"status":422}"#, .permanentRefusal(discardable: true)),
            (200, #"{"status":422}"#, .permanentRefusal(discardable: true)),
            (409, #"{"status":422}"#, .permanentRefusal(discardable: false)),
            (409, #"{"status":200}"#, .permanentRefusal(discardable: false)),
            (422, "fake non-JSON", .permanentRefusal(discardable: false)),
            (200, #"{"status":423}"#, .permanentRefusal(discardable: false)),
            (429, #"{"status":200}"#, .busy),
            (200, #"{"status":408}"#, .busy),
            (503, #"{"status":422}"#, .lostReply),
            (409, #"{"status":503}"#, .lostReply),
            (202, #"{"status":200}"#, .lostReply),
            (200, "fake non-JSON", .lostReply),
            (401, "fake non-JSON", .accountProblem),
            (601, "fake non-JSON", .accountProblem),
            (200, #"{"status":401}"#, .accountProblem),
            (200, #"{"status":601}"#, .accountProblem),
            (200, #"{"status":200}"#, .unusableSuccess),
            (200, #"{"status":200,"kem_cipher1":42}"#, .unusableSuccess),
            (200, #"{"status":200,"kem_cipher1":"fake-short-cipher"}"#, .unusableSuccess),
            (200, #"{"status":200,"kem_cipher1":"fake-cipher","ip_address":"10.0.0.3/99"}"#, .unusableSuccess),
            (200, #"{"status":200,"kem_cipher1":"fake-cipher","ip_address":42}"#, .unusableSuccess),
            (200, #"{"kem_cipher1":"fake-invalid-cipher"}"#, .lostReply)
        ] {
            XCTAssertEqual(classify(Self.reply(http, body)), outcome, "HTTP \(http) with \(body)")
        }
    }

    func testAmbiguousStatusCannotConfirmSuccessOrDiscardFreshCandidate() async throws {
        for fields in ["", #""status":null,"#] {
            let body = "{\(fields)\"ip_address\":\"10.0.0.3/24\",\"kem_cipher1\":\"fake-cipher\"}"
            for (http, result) in [(200, RenewalRun.Result.lostReply), (422, .refused)] {
                let f = try Fixture()
                let spy = Spy([Self.reply(http, body)])
                await f.run(spy, expect: result)
                XCTAssertEqual(spy.requests.count, 1)
                guard let note = try f.note() else {
                    XCTFail("HTTP \(http) with \(body) removed the candidate")
                    continue
                }
                XCTAssertEqual(note.phase, .prepared)
                XCTAssertEqual(try f.candidate(note), Self.candidate)
                XCTAssertEqual(try f.account(), Self.original)
            }
        }
    }

    func testMalformedStatusWithValidCredentialsCannotConfirmSuccessOrDiscardCandidate() {
        for (http, status, expected) in [
            (200, "{}", Ivpn.RenewalOutcome.lostReply),
            (200, "200.0", .lostReply),
            (422, "{}", .permanentRefusal(discardable: false)),
            (422, "422.0", .permanentRefusal(discardable: false))
        ] {
            let body = #"{"status":\#(status),"ip_address":"10.0.0.3/24","kem_cipher1":"fake-cipher"}"#
            let outcome = Ivpn.renewalOutcome(Self.reply(http, body), account: Self.original, candidate: Self.candidate,
                                              kyber: FakeKyber(), now: Self.now)
            XCTAssertTrue(outcome == expected, "HTTP \(http) with status \(status) should yield \(expected)")
        }
    }

    // T2–T3
    func testConnectSavesCandidateBeforeSendingItsKeys() async throws {
        let f = try Fixture()
        let spy = Spy([good])
        spy.onSend = { request in
            let note = try XCTUnwrap(f.note())
            XCTAssertEqual(note.phase, .prepared)
            XCTAssertEqual(f.generations, 1)
            let saved = try f.candidate(note)
            XCTAssertEqual(saved, Self.candidate)
            try self.checkRequest(request, candidate: saved)
        }
        await f.run(spy, expect: .installed)
        XCTAssertEqual(spy.requests.count, 1)
        XCTAssertEqual(try f.installedKey(), Self.candidate.privateKey)
        XCTAssertNil(try f.note())
    }

    // T4
    func testBeginFailureMakesNoRequest() async throws {
        let f = try Fixture()
        let spy = Spy([])
        try f.permissions(0o500)
        await f.run(spy, expect: .storageFailure)
        try f.permissions(0o700)
        XCTAssertEqual(f.generations, 1)
        XCTAssertTrue(spy.requests.isEmpty)
        XCTAssertNil(try f.note())
        XCTAssertEqual(try f.account(), Self.original)
    }

    // T5–T7, T9–T10
    func testNewRenewalGatesOnTriggerAgeProviderAndImportedPending() async throws {
        let f = try Fixture()
        let noRequests = Spy([])
        await f.run(noRequests, trigger: .healthCheck, expect: .notDue)
        await f.run(noRequests, schedule: .never, expect: .notDue)
        await f.run(noRequests, schedule: .oneMonth, expect: .notDue)
        let unused = try Fixture(active: false)
        await unused.run(noRequests, expect: .notDue)
        XCTAssertEqual(unused.generations, 0)
        XCTAssertNil(try unused.note())
        let importedRoute = try Fixture(importedRoute: true)
        await importedRoute.run(noRequests, expect: .notDue)
        XCTAssertEqual(importedRoute.generations, 0)
        XCTAssertNil(try importedRoute.note())
        XCTAssertEqual(f.generations, 0)
        XCTAssertNil(try f.note())

        var legacy = Self.original
        legacy.psk = nil
        legacy.keyAt = Self.now
        let missing = try Fixture(account: legacy)
        await missing.run(Spy([good]), schedule: .never, expect: .installed)
        XCTAssertEqual(missing.generations, 1)
        XCTAssertEqual(try missing.account().psk, Self.nextPSK)

        legacy.pending = Self.candidate
        let imported = try Fixture(account: legacy)
        await imported.run(noRequests, expect: .notDue)
        XCTAssertEqual(imported.generations, 0)
        XCTAssertEqual(try imported.account(), legacy)
        XCTAssertNil(try imported.note())
        XCTAssertTrue(noRequests.requests.isEmpty)
    }

    // T8
    func testPostponedReceiptsDoNotReplayOnHealth() async throws {
        for unconfirmed in [false, true] {
            let f = try Fixture()
            let note = try await f.seed(.observed, unconfirmed: unconfirmed)
            let saved = try f.receiptBytes()
            let noRequests = Spy([])
            for _ in 0..<2 {
                await f.run(noRequests, trigger: .healthCheck, expect: .notDue)
                XCTAssertEqual(try f.receiptBytes(), saved)
            }
            XCTAssertTrue(noRequests.requests.isEmpty)
            XCTAssertEqual(try f.candidate(note).unconfirmed, unconfirmed)
            XCTAssertEqual(f.generations, 0)
        }
    }

    // T11–T12
    func testOnlyFreshInvalidKeyRefusalDeletesCandidate() async throws {
        let f = try Fixture()
        await f.run(Spy([invalid]), expect: .refused)
        XCTAssertNil(try f.note())
        XCTAssertEqual(try f.account(), Self.original)

        for reply in [refusal, Self.reply(423, #"{}"#), Self.reply(422, "fake unreadable reply")] {
            let f = try Fixture()
            let accounts = try f.accountBytes()
            let spy = Spy([reply])
            var before: Data?
            spy.onSend = { _ in before = try f.receiptBytes() }
            await f.run(spy, expect: .refused)
            XCTAssertNotNil(before)
            XCTAssertEqual(try f.receiptBytes(), before)
            XCTAssertEqual(try f.note()?.phase, .prepared)
            XCTAssertEqual(try f.accountBytes(), accounts)
        }
    }

    // Store still calls this preparation local, but it belongs to an earlier run.
    func testSameLaunchLostReplyThenInvalidKeyKeepsCandidateAndPostpones() async throws {
        let f = try Fixture()
        await f.run(Spy([.noReply]), expect: .lostReply)
        let before = try XCTUnwrap(f.note())
        let owner = try XCTUnwrap(f.store.renewalOwner(.ivpn))
        let fact = await f.store.observeRenewal(owner, air: AirCleanup(vault: f.vault)) { Fixture.entry() }
        XCTAssertEqual(fact, .preparedHere(before))
        let spy = Spy([invalid])
        let bytes = try f.receiptBytes()
        spy.onSend = { request in
            XCTAssertEqual(try f.receiptBytes(), bytes)
            try self.checkRequest(request, candidate: f.candidate(before))
        }
        await f.run(spy, expect: .refused)
        let after = try XCTUnwrap(f.note())
        XCTAssertEqual(after.phase, .observed)
        XCTAssertEqual(after.id, before.id)
        XCTAssertEqual(after.payload, before.payload)
        XCTAssertEqual(f.generations, 1)
        XCTAssertEqual(try f.account(), Self.original)
    }

    // T13, T21
    func testRelaunchRefusalsPostponeThenConnectInstallsTheSameKey() async throws {
        for reply in [invalid, refusal] {
            let f = try Fixture()
            let before = try await f.seed(.prepared)
            let reopened = f.reopen()
            let spy = Spy([reply, .noReply, .noReply, .noReply, good])
            spy.onSend = { request in try self.checkRequest(request, candidate: f.candidate(before)) }
            await f.run(spy, store: reopened, expect: .refused)
            let postponed = try XCTUnwrap(f.note())
            XCTAssertEqual(postponed.phase, .observed)
            XCTAssertEqual(postponed.id, before.id)
            XCTAssertEqual(postponed.payload, before.payload)
            let bytes = try f.receiptBytes()
            await f.run(spy, store: reopened, trigger: .healthCheck, expect: .notDue)
            XCTAssertEqual(spy.requests.count, 1)
            XCTAssertEqual(try f.receiptBytes(), bytes)
            for _ in 0..<3 {
                await f.run(spy, store: reopened, expect: .lostReply)
                XCTAssertEqual(try f.receiptBytes(), bytes)
            }
            await f.run(spy, store: reopened, schedule: .never, expect: .installed)
            XCTAssertEqual(spy.requests.count, 5)
            XCTAssertEqual(f.generations, 0)
            XCTAssertEqual(try f.installedKey(), Self.candidate.privateKey)
            XCTAssertNil(try f.note())
        }
    }

    func testRefusalPostponesAnUnconfirmedCandidateAndPreservesPostponedReceipts() async throws {
        let f = try Fixture()
        let requested = try await f.seed(.requested, unconfirmed: true)
        await f.run(Spy([invalid]), expect: .refused)
        let postponed = try XCTUnwrap(f.note())
        XCTAssertEqual(postponed.phase, .observed)
        XCTAssertEqual(postponed.payload, requested.payload)

        for unconfirmed in [false, true] {
            let f = try Fixture()
            _ = try await f.seed(.observed, unconfirmed: unconfirmed)
            let bytes = try f.receiptBytes()
            for reply in [invalid, refusal] {
                await f.run(Spy([reply]), expect: .refused)
                XCTAssertEqual(try f.receiptBytes(), bytes)
            }
        }
    }

    // T14, T22
    func testInstallWriteFailureLeavesOldAccountsAndReadyReceiptForLocalRecovery() async throws {
        let f = try Fixture()
        let accounts = try f.accountBytes()
        f.fault.blockInstall.withLock { $0 = true }
        await f.run(Spy([good]), expect: .storageFailure)
        try f.permissions(0o700)
        f.fault.blockInstall.withLock { $0 = false }
        XCTAssertEqual(try f.accountBytes(), accounts)
        XCTAssertEqual(try f.account(), Self.original)
        XCTAssertEqual(try f.note()?.phase, .ready)
        let recovery = Spy([])
        await f.run(recovery, store: f.reopen(), expect: .installed)
        XCTAssertTrue(recovery.requests.isEmpty)
        XCTAssertEqual(try f.installedKey(), Self.candidate.privateKey)
        XCTAssertNil(try f.note())
    }

    func testScheduledDispatchOffLeavesSavedBytesUntouched() async throws {
        for pending in [false, true] {
            let f = try Fixture()
            if pending { _ = try await f.seed(.prepared) }
            let accounts = try f.accountBytes()
            let receipt = try f.receiptBytes()
            let setup = try Data(contentsOf: f.dir.appending(path: "setup.bin"))
            let spy = Spy([])
            for trigger in [RenewalSchedule.Trigger.connect, .healthCheck] {
                let result = await f.dispatch(spy, trigger: trigger, feature: .configured, admission: {
                    XCTFail("Renewal is off. Permission should not be queried.")
                    return f.gate
                })
                XCTAssertEqual(result, .disabled)
            }
            XCTAssertTrue(spy.requests.isEmpty)
            XCTAssertEqual(f.generations, 0)
            XCTAssertEqual(try f.accountBytes(), accounts)
            XCTAssertEqual(try f.receiptBytes(), receipt)
            XCTAssertEqual(try Data(contentsOf: f.dir.appending(path: "setup.bin")), setup)
        }
    }

    func testScheduledDispatchRequiresCurrentExtensionPermission() async throws {
        let f = try Fixture()
        let accounts = try f.accountBytes()
        let spy = Spy([])
        for (gate, expected) in [(RenewalGateOutcome<KeyRenewal.Admission>.busy, RenewalRun.Result.busy),
                                 (.unavailable, .notAdmitted), (.lost, .notAdmitted)] {
            let result = await f.dispatch(spy, admission: { gate })
            XCTAssertEqual(result, expected)
        }
        XCTAssertTrue(spy.requests.isEmpty)
        XCTAssertEqual(f.generations, 0)
        XCTAssertNil(try f.note())
        XCTAssertEqual(try f.accountBytes(), accounts)

        var permission = f.gate
        let sent = Spy([good])
        sent.onSend = { _ in permission = .lost }
        let result = await f.dispatch(sent, admission: { permission })
        XCTAssertEqual(result, .stale)
        XCTAssertEqual(sent.requests.count, 1)
        XCTAssertEqual(try f.note()?.phase, .prepared)
        XCTAssertEqual(try f.accountBytes(), accounts)
        XCTAssertFalse(f.store.hasRenewalReservationForTesting(.ivpn))
    }

    func testScheduledDispatchUsesSavedIntervalAndOnlyRecoversReadyReceiptOnHealth() async throws {
        let deferred = try Fixture(schedule: .twoWeeks)
        let noRequests = Spy([])
        let deferredResult = await deferred.dispatch(noRequests)
        XCTAssertEqual(deferredResult, .notDue)
        XCTAssertEqual(deferred.generations, 0)
        XCTAssertNil(try deferred.note())

        let f = try Fixture()
        let accounts = try f.accountBytes()
        let healthResult = await f.dispatch(noRequests, trigger: .healthCheck)
        XCTAssertEqual(healthResult, .notDue)
        XCTAssertNil(try f.note())
        f.fault.blockInstall.withLock { $0 = true }
        let interrupted = await f.dispatch(Spy([good]))
        try f.permissions(0o700)
        f.fault.blockInstall.withLock { $0 = false }
        XCTAssertEqual(interrupted, .storageFailure)
        XCTAssertEqual(try f.accountBytes(), accounts)
        XCTAssertEqual(try f.note()?.phase, .ready)

        let recovered = await f.dispatch(noRequests, store: f.reopen(), trigger: .healthCheck)
        XCTAssertEqual(recovered, .installed)
        XCTAssertTrue(noRequests.requests.isEmpty)
        XCTAssertEqual(f.generations, 1)
        XCTAssertTrue(try f.installedKey() == Self.candidate.privateKey)
        XCTAssertNil(try f.note())
    }

    func testScheduledRecoveryRefusesUnreadableReceipt() async throws {
        let f = try Fixture()
        let accounts = try f.accountBytes()
        let corrupt = Data([0])
        try corrupt.write(to: f.receipt)
        let spy = Spy([])
        let result = await f.dispatch(spy)
        XCTAssertEqual(result, .notAdmitted)
        XCTAssertTrue(spy.requests.isEmpty)
        XCTAssertEqual(f.generations, 0)
        XCTAssertEqual(try f.receiptBytes(), corrupt)
        XCTAssertEqual(try f.accountBytes(), accounts)
    }

    func testScheduledRecoveryFinishesAlreadyInstalledBytesAfterPermissionLoss() async throws {
        let rename = AsyncStream<Void>.makeStream()
        let resumeRename = DispatchSemaphore(value: 0)
        let armed = Mutex(false)
        let f = try Fixture(beforeRename: { name in
            guard name == "accounts.bin", armed.withLock({ $0 }) else { return }
            rename.continuation.finish()
            _ = resumeRename.wait(timeout: .now() + 10)
        })
        let owner = try XCTUnwrap(f.store.renewalOwner(.ivpn))
        let prepared = try await f.seed(.prepared)
        guard case .pending = await f.store.renewal(owner, .ready(prepared, f.replacement())) else {
            return XCTFail("Could not save the ready receipt")
        }
        let spy = Spy([])
        var permission = f.gate
        armed.withLock { $0 = true }
        let install = Task {
            let result = await f.dispatch(spy, trigger: .healthCheck, admission: { permission })
            rename.continuation.finish()
            return result
        }
        for await _ in rename.stream {}
        permission = .lost
        resumeRename.signal()
        let superseded = await install.value
        XCTAssertEqual(superseded, .stale)
        XCTAssertEqual(try f.note()?.phase, .ready)
        XCTAssertTrue(try f.installedKey() == Self.candidate.privateKey)
        let bytes = try f.accountBytes()

        let recovered = await f.dispatch(spy, store: f.reopen(), trigger: .healthCheck)
        XCTAssertEqual(recovered, .installed)
        XCTAssertTrue(spy.requests.isEmpty)
        XCTAssertEqual(f.generations, 0)
        XCTAssertEqual(try f.accountBytes(), bytes)
        XCTAssertNil(try f.note())
    }

    // T15. Deny only the key read for the .ready write, before it can replace the prepared receipt.
    func testReadyWriteFailureMarksUnconfirmedAndKeepsSameKeyForRecovery() async throws {
        let f = try Fixture()
        let spy = Spy([good, good])
        spy.onSend = { _ in f.fault.denyKeyRead.withLock { $0 = 5 } }
        await f.run(spy, expect: .storageFailure)
        XCTAssertEqual(f.fault.deniedReads.withLock { $0 }, 1)
        let note = try XCTUnwrap(f.note())
        XCTAssertEqual(note.phase, .requested)
        try checkCandidate(f.candidate(note), unconfirmed: true)
        XCTAssertEqual(try f.account(), Self.original)
        let bytes = try f.receiptBytes()
        let health = Spy([.noReply])
        // As Android (IvpnTest.kt ~440): a health check replays the identical pending request; a lost reply changes nothing.
        await f.run(health, trigger: .healthCheck, expect: .lostReply)
        XCTAssertEqual(health.requests.count, 1)
        XCTAssertEqual(try f.receiptBytes(), bytes)
        spy.onSend = { request in try self.checkRequest(request, candidate: f.candidate(note)) }
        await f.run(spy, expect: .installed)
        XCTAssertEqual(spy.requests.count, 2)
        XCTAssertEqual(f.generations, 1)
        XCTAssertEqual(try f.installedKey(), Self.candidate.privateKey)
    }

    func testResumedReadyWriteFailurePostponesWithSameUnconfirmedKey() async throws {
        let states: [(KeyRenewal.Phase, Bool?)] = [
            (.prepared, nil), (.requested, true), (.observed, false), (.observed, true)
        ]
        for (phase, unconfirmed) in states {
            let f = try Fixture()
            let before = try await f.seed(phase, unconfirmed: unconfirmed)
            let reopened = f.reopen()
            let accounts = try f.accountBytes()
            let spy = Spy([good, good])
            spy.onSend = { request in
                try self.checkRequest(request, candidate: f.candidate(before))
                f.fault.denyKeyRead.withLock { $0 = 5 }
            }
            await f.run(spy, store: reopened, expect: .storageFailure)
            XCTAssertEqual(spy.requests.count, 1)
            XCTAssertEqual(f.fault.deniedReads.withLock { $0 }, 1)
            let postponed = try XCTUnwrap(f.note())
            XCTAssertEqual(postponed.id, before.id)
            XCTAssertEqual(postponed.phase, .observed)
            try checkCandidate(f.candidate(postponed), unconfirmed: true)
            XCTAssertEqual(try f.accountBytes(), accounts)

            spy.onSend = { request in try self.checkRequest(request, candidate: f.candidate(postponed)) }
            await f.run(spy, store: reopened, expect: .installed)
            XCTAssertEqual(spy.requests.count, 2)
            XCTAssertEqual(f.generations, 0)
            XCTAssertEqual(try f.installedKey(), Self.candidate.privateKey)
            XCTAssertNil(try f.note())
        }
    }

    func testFreshAcknowledgementFallsBackWhenRequestedWriteIsRefused() async throws {
        let f = try Fixture()
        let spy = Spy([unusable])
        spy.onSend = { _ in f.fault.denyKeyRead.withLock { $0 = 5 } }
        await f.run(spy, expect: .unusableSuccess)
        XCTAssertEqual(f.fault.deniedReads.withLock { $0 }, 1)
        let note = try XCTUnwrap(f.note())
        XCTAssertEqual(note.phase, .observed)
        try checkCandidate(f.candidate(note), unconfirmed: true)
        XCTAssertEqual(try f.account(), Self.original)
    }

    // T16–T18
    func testUnusableAcknowledgementsProgressWithoutChangingCandidateKeys() async throws {
        let f = try Fixture()
        let spy = Spy([unusable, unusable, unusable, good])
        await f.run(spy, expect: .unusableSuccess)
        let requested = try XCTUnwrap(f.note())
        XCTAssertEqual(requested.phase, .requested)
        try checkCandidate(f.candidate(requested), unconfirmed: true)

        let requestedBytes = try f.receiptBytes()
        let health = Spy([.noReply])
        // As Android (IvpnTest.kt ~440): a health check replays the identical pending request; a lost reply changes nothing.
        await f.run(health, trigger: .healthCheck, expect: .lostReply)
        XCTAssertEqual(health.requests.count, 1)
        XCTAssertEqual(try f.receiptBytes(), requestedBytes)
        await f.run(spy, expect: .unusableSuccess)
        let postponed = try XCTUnwrap(f.note())
        XCTAssertEqual(postponed.phase, .observed)
        XCTAssertEqual(postponed.payload, requested.payload)
        let bytes = try f.receiptBytes()
        await f.run(spy, trigger: .healthCheck, expect: .notDue)
        XCTAssertEqual(spy.requests.count, 2)
        await f.run(spy, expect: .unusableSuccess)
        XCTAssertEqual(try f.receiptBytes(), bytes)
        await f.run(spy, expect: .installed)
        XCTAssertEqual(try f.installedKey(), Self.candidate.privateKey)

        for phase in [KeyRenewal.Phase.prepared, .observed] {
            let f = try Fixture()
            let before = try await f.seed(phase, unconfirmed: false)
            await f.run(Spy([unusable]), store: f.reopen(), expect: .unusableSuccess)
            let after = try XCTUnwrap(f.note())
            XCTAssertEqual(after.id, before.id)
            XCTAssertEqual(after.phase, .observed)
            try checkCandidate(f.candidate(after), unconfirmed: true)
        }
    }

    // T19–T20
    func testUncertainBusyAndSignedOutRepliesLeaveEveryPendingStateByteIdentical() async throws {
        let replies: [(Ivpn.RenewalReply, RenewalRun.Result)] = [
            (Self.reply(429, ""), .busy), (.noReply, .lostReply), (Self.reply(503, "{}"), .lostReply),
            (Self.reply(200, #"{"status":401}"#), .accountProblem), (Self.reply(601, ""), .accountProblem),
            (Self.reply(409, #"{"status":503}"#), .lostReply), (unacknowledged, .lostReply)
        ]
        let states: [(KeyRenewal.Phase?, Bool)] = [
            (nil, false), (.prepared, false), (.requested, true), (.observed, false), (.observed, true)
        ]
        for (phase, unconfirmed) in states {
            for (reply, result) in replies {
                let f = try Fixture()
                if let phase { _ = try await f.seed(phase, unconfirmed: unconfirmed) }
                let accounts = try f.accountBytes()
                let spy = Spy([reply, good])
                var sent: Data?
                spy.onSend = { _ in sent = try f.receiptBytes() }
                await f.run(spy, expect: result)
                XCTAssertNotNil(sent)
                // A sign-out postpones the same candidate: health rounds leave it, a connect still finishes it.
                let signedOut = result == .accountProblem
                if signedOut {
                    let postponed = try XCTUnwrap(f.note())
                    XCTAssertEqual(postponed.phase, .observed)
                    XCTAssertEqual(try f.candidate(postponed).privateKey, Self.candidate.privateKey)
                } else {
                    XCTAssertEqual(try f.receiptBytes(), sent)
                }
                let left = try f.receiptBytes()
                XCTAssertEqual(try f.accountBytes(), accounts)
                let health = Spy([.noReply])
                // As Android (IvpnTest.kt ~440): while the request isn't yet observed by the server, a health check replays
                // the identical pending request; once observed it waits for the next connect. Nothing pending changes.
                let replays = !signedOut && phase != .observed
                await f.run(health, trigger: .healthCheck, expect: replays ? .lostReply : .notDue)
                XCTAssertEqual(health.requests.count, replays ? 1 : 0, "\(phase.map { "\($0)" } ?? "none") \(result)")
                XCTAssertEqual(try f.receiptBytes(), left)
                await f.run(spy, expect: .installed)
                XCTAssertEqual(spy.requests.count, 2)
                XCTAssertEqual(spy.requests.first, spy.requests.last)
                XCTAssertEqual(try f.installedKey(), Self.candidate.privateKey)
            }
        }
    }

    // T23
    func testRelaunchAfterInstallFinishesWithoutRequest() async throws {
        let f = try Fixture()
        let original = try f.accountBytes()
        f.fault.blockFinish.withLock { $0 = original }
        await f.run(Spy([good]), expect: .storageFailure)
        try f.permissions(0o700)
        f.fault.blockFinish.withLock { $0 = nil }
        let bytes = try f.accountBytes()
        XCTAssertNotEqual(bytes, original)
        XCTAssertEqual(try f.installedKey(), Self.candidate.privateKey)
        XCTAssertEqual(try f.note()?.phase, .ready)
        let spy = Spy([])
        await f.run(spy, store: f.reopen(), expect: .installed)
        XCTAssertTrue(spy.requests.isEmpty)
        XCTAssertNil(try f.note())
        XCTAssertEqual(try f.accountBytes(), bytes)
    }

    // T24
    func testReceiptHelperDistinguishesAbsenceFromUnreadableOrCorruptReceipt() async throws {
        let f = try Fixture()
        XCTAssertNil(try f.note())
        let spy = Spy([])
        try Data([0]).write(to: f.receipt)
        XCTAssertThrowsError(try f.note())
        await f.run(spy, expect: .notAdmitted)
        XCTAssertTrue(f.vault.write(KeyRenewal.Provider.ivpn.file, Data("invalid receipt JSON".utf8)))
        XCTAssertThrowsError(try f.note())
        try FileManager.default.removeItem(at: f.receipt)
        try FileManager.default.createSymbolicLink(at: f.receipt, withDestinationURL: f.dir.appending(path: "missing"))
        XCTAssertThrowsError(try f.note())
        await f.run(spy, expect: .notAdmitted)
        XCTAssertTrue(spy.requests.isEmpty)
        XCTAssertEqual(f.generations, 0)
        try FileManager.default.removeItem(at: f.receipt)
        XCTAssertNil(try f.note())
    }

    // T25
    func testStoreAllowsOnlyTheApprovedReceiptTransitions() async throws {
        let f = try Fixture()
        let prepared = try await f.seed(.prepared)
        let reopened = f.reopen()
        let owner = try XCTUnwrap(reopened.renewalOwner(.ivpn))
        let denied = await reopened.renewal(owner, .advance(prepared, .requested, prepared.payload), engineEpoch: { [7] })
        XCTAssertEqual(denied, .unavailable)
        let observed = await reopened.renewal(owner, .advance(prepared, .observed, prepared.payload))
        guard case .pending(let postponed) = observed else { return XCTFail("Could not postpone inherited preparation") }
        let bytes = try f.receiptBytes()
        let same = await reopened.renewal(owner, .advance(postponed, .observed, postponed.payload))
        XCTAssertEqual(same, .unavailable)
        XCTAssertEqual(try f.receiptBytes(), bytes)
        var changed = Self.candidate
        changed.unconfirmed = true
        let payload = try JSONEncoder().encode(changed)
        let update = await reopened.renewal(owner, .advance(postponed, .observed, payload))
        guard case .pending(let unconfirmed) = update else { return XCTFail("Could not record postponed acknowledgement") }
        XCTAssertEqual(unconfirmed.payload, payload)
        let backwards = await reopened.renewal(owner, .advance(unconfirmed, .requested, payload))
        XCTAssertEqual(backwards, .unavailable)

        let other = try Fixture()
        let before = try await other.seed(.prepared)
        let freshStore = other.reopen()
        let freshOwner = try XCTUnwrap(freshStore.renewalOwner(.ivpn))
        let ready = await freshStore.renewal(freshOwner, .ready(before, other.replacement()))
        guard case .pending(let replacement) = ready else { return XCTFail("Could not mark inherited preparation ready") }
        XCTAssertEqual(replacement.phase, .ready)

        let requested = try Fixture()
        let sent = try await requested.seed(.requested)
        let sendingOwner = try XCTUnwrap(requested.store.renewalOwner(.ivpn))
        let rewind = await requested.store.renewal(sendingOwner, .advance(sent, .prepared, sent.payload))
        XCTAssertEqual(rewind, .unavailable)
    }

    func testStoreRejectsKeyChangesWhenUpdatingIvpnCandidates() async throws {
        let keys: [WritableKeyPath<Ivpn.Pending, String>] = [
            \.privateKey, \.publicKey, \.kemPrivate, \.kemPublic
        ]
        let transitions: [(KeyRenewal.Phase, KeyRenewal.Phase)] = [
            (.prepared, .requested), (.prepared, .observed), (.requested, .observed), (.observed, .observed)
        ]
        for (from, to) in transitions {
            for key in keys {
                let f = try Fixture()
                let note = try await f.seed(from)
                let bytes = try f.receiptBytes()
                let owner = try XCTUnwrap(f.store.renewalOwner(.ivpn))
                var changed = Self.candidate
                changed[keyPath: key] = "fake-other-key"
                changed.unconfirmed = true
                let payload = try JSONEncoder().encode(changed)
                let result = await f.store.renewal(owner, .advance(note, to, payload), engineEpoch: { [7] })
                XCTAssertTrue(result == .unavailable, "Accepted a change to \(key) from \(from) to \(to)")
                XCTAssertTrue(try f.receiptBytes() == bytes, "Changed the saved receipt")
            }
        }
    }

    func testStoreRejectsClearingAnUnconfirmedIvpnCandidate() async throws {
        for phase in [KeyRenewal.Phase.prepared, .requested, .observed] {
            for unconfirmed in [false, nil] as [Bool?] {
                let f = try Fixture()
                let note = try await f.seed(phase, unconfirmed: true)
                let bytes = try f.receiptBytes()
                let owner = try XCTUnwrap(f.store.renewalOwner(.ivpn))
                var changed = Self.candidate
                changed.unconfirmed = unconfirmed
                let payload = try JSONEncoder().encode(changed)
                let result = await f.store.renewal(owner, .advance(note, .observed, payload))
                XCTAssertTrue(result == .unavailable, "Cleared unconfirmed from \(phase)")
                XCTAssertTrue(try f.receiptBytes() == bytes, "Changed the saved receipt")
            }
        }
    }

    // T26 and T27's approved deferral. No old reply overwrites a new account or retires its orphan receipt.
    func testReplyCannotOverwriteReplacedOrRemovedAccount() async throws {
        var replacement = Self.original
        replacement.sessionToken = "fake-new-session"
        for newAccount in [replacement, nil] {
            let f = try Fixture()
            let before = try await f.seed(.prepared)
            let bytes = try f.receiptBytes()
            let reopened = f.reopen()
            let spy = Spy([good])
            let blob = newAccount.map(JSON.encode)
            spy.onSend = { _ in
                let saved = await withCheckedContinuation { continuation in
                    reopened.account("ivpn", blob) { ok in continuation.resume(returning: ok) }
                }
                XCTAssertTrue(saved)
            }
            await f.run(spy, store: reopened, expect: .stale)
            XCTAssertEqual(spy.requests.count, 1)
            XCTAssertEqual(try f.receiptBytes(), bytes)
            XCTAssertEqual(try f.note(), before)
            XCTAssertEqual(reopened.accounts["ivpn"], blob)
            let next = Spy([])
            await f.run(next, store: reopened, expect: newAccount == nil ? .notDue : .notAdmitted)
            XCTAssertTrue(next.requests.isEmpty)
            if newAccount == nil {
                let saved = await withCheckedContinuation { continuation in
                    reopened.account("ivpn", JSON.encode(replacement)) { ok in continuation.resume(returning: ok) }
                }
                XCTAssertTrue(saved)
                await f.run(next, store: reopened, expect: .notAdmitted)
                XCTAssertEqual(try f.receiptBytes(), bytes)
            }
        }
    }

    func testExplicitSignOutRetiresOnlyAnExactInheritedReceipt() async throws {
        var otherIdentity = Self.original
        otherIdentity.accountId = "fake-other-account"
        var otherKey = Self.original
        otherKey.privateKey = WgKeys.generate().privateKey

        for (departing, matches) in [(Self.original, true), (otherIdentity, false), (otherKey, false)] {
            let f = try Fixture()
            let receipt = try await f.seed(.prepared)
            let s = f.reopen()
            func save(_ blob: String?) async {
                let saved = await withCheckedContinuation { done in
                    s.account("ivpn", blob) { done.resume(returning: $0) }
                }
                XCTAssertTrue(saved)
            }

            if !matches { await save(JSON.encode(departing)) }
            XCTAssertEqual(try f.note(), receipt, "A receipt changed before sign-out")
            s.beginAccountSignOut("ivpn")
            await save(nil)
            XCTAssertNil(f.reopen().accounts["ivpn"])
            if matches {
                XCTAssertNil(try f.note(), "The departed account still holds a receipt")
                await save(JSON.encode(otherIdentity))
                let owner = try XCTUnwrap(s.renewalOwner(.ivpn))
                let next = await s.renewal(owner, .begin(Data([1])))
                guard case .pending = next else { return XCTFail("The new sign-in cannot reserve renewal") }
            } else {
                XCTAssertEqual(try f.note(), receipt, "Sign-out removed a receipt for other credentials")
            }
        }
    }

    func testSignOutAtFinalRenamePreventsInstallAndRetiresReceipt() async throws {
        let entered = AsyncStream<Void>.makeStream()
        let resumeRename = DispatchSemaphore(value: 0)
        let armed = Mutex(false)
        let f = try Fixture(beforeRename: { name in
            guard name == "accounts.bin", armed.withLock({ armed in
                let wasArmed = armed
                armed = false
                return wasArmed
            }) else { return }
            entered.continuation.finish()
            _ = resumeRename.wait(timeout: .now() + 10)
        })
        let original = try XCTUnwrap(f.store.accounts["ivpn"])
        let owner = try XCTUnwrap(f.store.renewalOwner(.ivpn))
        let prepared = try await f.seed(.prepared)
        guard case .pending(let ready) = await f.store.renewal(owner, .ready(prepared, f.replacement())) else {
            return XCTFail("Could not save the ready receipt")
        }
        armed.withLock { $0 = true }
        let install = Task {
            let result = await f.dispatch(Spy([]), trigger: .healthCheck)
            entered.continuation.finish()
            return result
        }
        for await _ in entered.stream {}
        XCTAssertFalse(armed.withLock { $0 }, "The final rename hook did not run")
        f.store.beginAccountSignOut("ivpn")
        resumeRename.signal()
        let installed = await install.value
        XCTAssertEqual(installed, .storageFailure)
        XCTAssertTrue(f.reopen().accounts["ivpn"] == original, "The replacement reached disk after sign-out started")
        await assertIVPNDeparture(f)
    }

    func testSignOutRetiresReadyReceiptWhenReplacementAlreadyReachedDisk() async throws {
        let f = try Fixture()
        let owner = try XCTUnwrap(f.store.renewalOwner(.ivpn))
        let prepared = try await f.seed(.prepared)
        guard case .pending = await f.store.renewal(owner, .ready(prepared, f.replacement())) else {
            return XCTFail("Could not save the ready receipt")
        }
        XCTAssertTrue(f.vault.write("accounts.bin", try JSONEncoder().encode(["ivpn": f.replacement()])))
        f.store.beginAccountSignOut("ivpn")
        await assertIVPNDeparture(f)
    }

    private func assertIVPNDeparture(_ f: Fixture) async {
        let saved = await withCheckedContinuation { done in
            f.store.account("ivpn", nil) { done.resume(returning: $0) }
        }
        XCTAssertTrue(saved)
        XCTAssertNil(f.reopen().accounts["ivpn"])
        XCTAssertNil(try f.note(), "The departed account still holds its receipt")
    }

    // T28
    func testConcurrentConnectAndHealthShareOneReservation() async throws {
        let f = try Fixture()
        let before = try await f.seed(.prepared)
        let second = Spy([])
        let result = await RenewalRun.ivpn(store: f.store, air: AirCleanup(vault: f.vault),
                                           schedule: .oneWeek, trigger: .connect, admission: { f.gate },
                                           clock: { Self.now }, keys: { throw Fail("Unexpected keygen") }, kyber: FakeKyber()) { _ in
            await f.run(second, trigger: .healthCheck, expect: .notAdmitted)
            XCTAssertEqual(try? f.note(), before)
            return self.good
        }
        XCTAssertEqual(result, .installed)
        XCTAssertTrue(second.requests.isEmpty)
        XCTAssertEqual(try f.installedKey(), Self.candidate.privateKey)
    }

    // T29
    func testPendingPayloadRemainsReadableAcrossVersions() throws {
        struct OldPending: Codable {
            let privateKey: String
            let publicKey: String
            let kemPublic: String
            let kemPrivate: String
        }
        var candidate = Self.candidate
        candidate.unconfirmed = true
        let old = try JSONDecoder().decode(OldPending.self, from: JSONEncoder().encode(candidate))
        XCTAssertEqual(old.privateKey, candidate.privateKey)
        XCTAssertEqual(old.publicKey, candidate.publicKey)
        XCTAssertEqual(old.kemPublic, candidate.kemPublic)
        XCTAssertEqual(old.kemPrivate, candidate.kemPrivate)
        let oldBytes = try JSONEncoder().encode(old)
        XCTAssertEqual(try JSONDecoder().decode(Ivpn.Pending.self, from: oldBytes), Self.candidate)
        let android = """
        {"accountId":"fake-ivpn-account","sessionToken":"fake-session-token","privateKey":"fake-old","ipAddress":"10.0.0.2",
         "pending":{"privateKey":"fake-private","publicKey":"fake-public","kemPublic":"fake-kem-public",
                    "kemPrivate":"fake-kem-private","unconfirmed":true,"postponed":true}}
        """
        XCTAssertEqual(try Ivpn.account(android).pending?.unconfirmed, true)
    }

    private func checkRequest(_ request: Ivpn.RenewalRequest, candidate: Ivpn.Pending) throws {
        XCTAssertEqual(request.method, "POST")
        XCTAssertEqual(request.path, "/v4/session/wg/set")
        let fields = try JSONDecoder().decode([String: String].self, from: request.body)
        XCTAssertEqual(fields, ["session_token": "fake-session-token", "public_key": candidate.publicKey,
                                "connected_public_key": "", "kem_public_key1": candidate.kemPublic,
                                "kem_library_version": "0.10.0"])
    }

    private func checkCandidate(_ actual: Ivpn.Pending, unconfirmed: Bool) {
        var expected = Self.candidate
        expected.unconfirmed = unconfirmed
        XCTAssertEqual(actual, expected)
    }

    private final class Spy {
        var requests: [Ivpn.RenewalRequest] = []
        var onSend: (Ivpn.RenewalRequest) async throws -> Void = { _ in }
        private var replies: [Ivpn.RenewalReply]
        init(_ replies: [Ivpn.RenewalReply]) { self.replies = replies }

        func send(_ request: Ivpn.RenewalRequest) async -> Ivpn.RenewalReply {
            requests.append(request)
            do { try await onSend(request) } catch { XCTFail("Could not inspect request: \(error)") }
            guard !replies.isEmpty else { XCTFail("Unexpected provider call"); return .noReply }
            return replies.removeFirst()
        }
    }

    private final class SaveFault: Sendable {
        let blockInstall = Mutex(false)
        let blockFinish = Mutex<Data?>(nil)
        let denyKeyRead = Mutex<Int?>(nil)
        let deniedReads = Mutex(0)
    }

    @MainActor
    private final class Fixture {
        let dir = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        let suite = "IvpnRenewalTests.\(UUID())"
        let defaults: UserDefaults
        let vault: Sealed
        let store: Store
        let fault = SaveFault()
        var generations = 0
        var gate: RenewalGateOutcome<KeyRenewal.Admission> { .entered(Self.entry()) }
        var receipt: URL { dir.appending(path: KeyRenewal.Provider.ivpn.file) }

        static func entry() -> KeyRenewal.Admission {
            KeyRenewal.Admission(epoch: [7], phase: .off, testing: false, busy: false, erasing: false)!
        }

        init(account: Ivpn.Account = IvpnRenewalTests.original, active: Bool = true, importedRoute: Bool = false,
             schedule: RenewalSchedule? = nil,
             beforeRename: (@Sendable (String) -> Void)? = nil) throws {
            let key = SymmetricKey(size: .bits256)
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
            defaults.set(UUID().uuidString, forKey: "setupStamp")
            let reader = Sealed(dir: dir, key: { key })
            vault = Sealed(dir: dir, sync: { [fault, dir] in
                let ready = fault.blockInstall.withLock { $0 } && (try? reader.open(KeyRenewal.Provider.ivpn.file))
                    .flatMap { try? JSONDecoder().decode(KeyRenewal.self, from: $0).phase } == .ready
                let installed = fault.blockFinish.withLock { $0 }.map { old in
                    (try? Data(contentsOf: dir.appending(path: "accounts.bin"))) != old
                } == true
                if ready || installed {
                    do {
                        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: dir.path)
                    } catch { return false }
                }
                return true
            }, beforeRename: beforeRename, key: { [fault] in
                let deny = fault.denyKeyRead.withLock { remaining in
                    guard let count = remaining else { return false }
                    remaining = count > 1 ? count - 1 : nil
                    return count == 1
                }
                if deny { fault.deniedReads.withLock { $0 += 1 }; return nil }
                return key
            })
            XCTAssertTrue(vault.write("accounts.bin", try JSONEncoder().encode(["ivpn": JSON.encode(account)])))
            var route = Route(id: "fake-route", loc: Location(provider: "ivpn"))
            if importedRoute {
                route.wg = WgPeer(name: "fake", privateKey: "fake-private", address: ["192.0.2.1/32"],
                                  publicKey: "fake-public", endpoint: "192.0.2.2:1", allowedIps: ["0.0.0.0/0"])
            }
            var setup = Setup(routes: [route], defaultRoute: active ? route.id : DIRECT)
            setup.profileSalt = UUID().uuidString
            if let schedule { setup.setRenewalInterval(schedule, for: "ivpn") }
            let encoder = JSONEncoder()
            encoder.userInfo[Setup.includeProfileSalt] = true
            XCTAssertTrue(vault.write("setup.bin", try encoder.encode(setup)))
            store = Store(dir: dir, vault: vault, defaults: defaults)
        }

        deinit {
            UserDefaults(suiteName: suite)?.removePersistentDomain(forName: suite)
            try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
            try? FileManager.default.removeItem(at: dir)
        }

        func permissions(_ mode: Int) throws {
            try FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: dir.path)
        }

        func reopen() -> Store { Store(dir: dir, vault: vault, defaults: defaults) }
        func account() throws -> Ivpn.Account { try Ivpn.account(XCTUnwrap(reopen().accounts["ivpn"])) }
        func accountBytes() throws -> Data { try Data(contentsOf: dir.appending(path: "accounts.bin")) }
        func installedKey() throws -> String { try account().privateKey }

        func receiptBytes() throws -> Data? {
            guard try hasReceipt() else { return nil }
            return try Data(contentsOf: receipt)
        }

        func note() throws -> KeyRenewal? {
            guard try hasReceipt() else { return nil }
            guard let payload = try vault.open(KeyRenewal.Provider.ivpn.file) else {
                throw Fail("Test receipt disappeared")
            }
            return try JSONDecoder().decode(KeyRenewal.self, from: payload)
        }

        private func hasReceipt() throws -> Bool {
            var info = stat()
            guard lstat(receipt.path, &info) == 0 else {
                if errno == ENOENT { return false }
                throw Fail("Could not inspect test receipt")
            }
            guard info.st_mode & S_IFMT == S_IFREG else { throw Fail("Test receipt is not a regular file") }
            return true
        }

        func candidate(_ note: KeyRenewal) throws -> Ivpn.Pending {
            try JSONDecoder().decode(Ivpn.Pending.self, from: note.payload)
        }

        func replacement() -> String {
            var account = IvpnRenewalTests.original
            account.privateKey = IvpnRenewalTests.candidate.privateKey
            account.psk = IvpnRenewalTests.nextPSK
            return JSON.encode(account)
        }

        func seed(_ phase: KeyRenewal.Phase, unconfirmed: Bool? = nil) async throws -> KeyRenewal {
            var candidate = IvpnRenewalTests.candidate
            candidate.unconfirmed = unconfirmed
            let payload = try JSONEncoder().encode(candidate)
            let owner = try XCTUnwrap(store.renewalOwner(.ivpn))
            let result = await store.renewal(owner, .begin(payload), engineEpoch: { [7] })
            guard case .pending(let note) = result else { throw Fail("Could not save preparation") }
            guard phase != .prepared else { return note }
            let advanced = await store.renewal(owner, .advance(note, phase, payload), engineEpoch: { [7] })
            guard case .pending(let next) = advanced else { throw Fail("Could not seed receipt phase") }
            return next
        }

        func run(_ spy: Spy, store: Store? = nil, trigger: RenewalSchedule.Trigger = .connect,
                 schedule: RenewalSchedule = .oneWeek, expect: RenewalRun.Result,
                 file: StaticString = #filePath, line: UInt = #line) async {
            let result = await RenewalRun.ivpn(store: store ?? self.store, air: AirCleanup(vault: vault),
                                               schedule: schedule, trigger: trigger,
                                               admission: { self.gate }, clock: { now },
                                               keys: { self.generations += 1; return IvpnRenewalTests.candidate }, kyber: FakeKyber(),
                                               send: spy.send)
            XCTAssertEqual(result, expect, file: file, line: line)
        }

        func dispatch(_ spy: Spy, store: Store? = nil, trigger: RenewalSchedule.Trigger = .connect,
                      feature: RenewalRun.Feature = .enabledForTesting,
                      admission: (() -> RenewalGateOutcome<KeyRenewal.Admission>)? = nil) async -> RenewalRun.Result {
            await RenewalRun.dispatch(.ivpn, store: store ?? self.store, trigger: trigger,
                                      admission: { admission?() ?? self.gate }, clock: { IvpnRenewalTests.now },
                                      kyber: FakeKyber(),
                                      keys: { self.generations += 1; return IvpnRenewalTests.candidate },
                                      sendIvpn: spy.send, feature: feature)
        }
    }
}
