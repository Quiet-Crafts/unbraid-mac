import XCTest

final class RenewalScheduleTests: XCTestCase {
    private let keyAt = Date(timeIntervalSince1970: 1_700_000_000)
    private func after(_ days: Double) -> Date { keyAt.addingTimeInterval(days * 86_400) }

    /// `allows` with the two state facts a test is not about left at their ordinary values: nothing begun, and a
    /// quantum-safe key IVPN gave unless a test says it never did.
    private func allows(_ trigger: RenewalSchedule.Trigger, pending: Bool = false, postponed: Bool = false,
                        keyMissing: Bool = false, last: Date, now: Date,
                        every: RenewalSchedule) -> Bool {
        RenewalSchedule.allows(trigger, pending: pending, pendingPostponed: postponed,
                               missingQuantumKey: keyMissing, last: last, now: now, every: every)
    }

    /// A provider's page starts where Android's does: IVPN gives a new key every week, AirVPN only when asked. A
    /// provider unbraid never renews (a key pasted by hand, an imported setup) has no interval at all.
    func testProviderDefaults() {
        XCTAssertEqual(RenewalSchedule.initial(for: "ivpn"), .oneWeek)
        XCTAssertEqual(RenewalSchedule.initial(for: "airvpn"), .never)
        XCTAssertEqual(RenewalSchedule.initial(for: "mullvad"), .never)
        XCTAssertEqual(RenewalSchedule.initial(for: ""), .never)
    }

    /// The six choices are Android's, in its order (`ROTATE_CHOICES`), and each says how many days it waits. Never is
    /// last on the page, after the five intervals, because Android lists "off" there.
    func testSixChoicesAndTheirDays() {
        XCTAssertEqual(RenewalSchedule.allCases, [.oneDay, .threeDays, .oneWeek, .twoWeeks, .oneMonth, .never])
        XCTAssertEqual(RenewalSchedule.allCases.compactMap(\.days), [1, 3, 7, 14, 30])
        XCTAssertEqual(RenewalSchedule.allCases.last, .never)
        XCTAssertNil(RenewalSchedule.never.days)
    }

    /// Never is never due, however long the key has been in use.
    func testNeverIsNeverDue() {
        XCTAssertFalse(RenewalSchedule.due(last: keyAt, now: after(10_000), every: .never))
        XCTAssertFalse(RenewalSchedule.due(last: .distantPast, now: after(10_000), every: .never))
    }

    /// A key is due one whole interval after it was given, and not a second before.
    func testDueOnlyAfterAFullInterval() {
        for every in RenewalSchedule.allCases where every != .never {
            let days = Double(every.days ?? 0)
            XCTAssertFalse(RenewalSchedule.due(last: keyAt, now: after(days - 1 / 86_400), every: every))
            XCTAssertTrue(RenewalSchedule.due(last: keyAt, now: after(days), every: every))
            XCTAssertTrue(RenewalSchedule.due(last: keyAt, now: after(days * 3), every: every))
        }
    }

    /// A Mac whose clock went backwards waits out the interval again: a key that only looks new is renewed after it,
    /// never at once.
    func testClockGoingBackwardsIsNotDue() {
        for every in RenewalSchedule.allCases {
            XCTAssertFalse(RenewalSchedule.due(last: keyAt, now: keyAt, every: every))
            XCTAssertFalse(RenewalSchedule.due(last: keyAt, now: keyAt.addingTimeInterval(-86_400), every: every))
            XCTAssertFalse(RenewalSchedule.due(last: keyAt, now: after(-400), every: every))
        }
    }

    /// A connect may start a change that is due; a health round only finishes one already begun, whose reply may be lost.
    func testHealthCheckNeverStartsAChange() {
        // Due and nothing begun: the connect starts it, the health round leaves it for the next connect.
        XCTAssertTrue(allows(.connect, last: keyAt, now: after(7), every: .oneWeek))
        XCTAssertFalse(allows(.healthCheck, last: keyAt, now: after(7), every: .oneWeek))
        // Already begun: both finish it, even when the interval says nothing is due yet.
        XCTAssertTrue(allows(.connect, pending: true, last: keyAt, now: after(1), every: .oneWeek))
        XCTAssertTrue(allows(.healthCheck, pending: true, last: keyAt, now: after(1), every: .oneWeek))
        // Never: neither trigger starts or finishes one by age.
        for trigger in [RenewalSchedule.Trigger.connect, .healthCheck] {
            XCTAssertFalse(allows(trigger, last: keyAt, now: after(365), every: .never))
        }
    }

    /// A connect that is neither already begun nor due starts nothing: renewal off, an interval not yet passed, or a
    /// clock that has not moved.
    func testConnectStartsNothingWhenItIsNotDue() {
        XCTAssertFalse(allows(.connect, last: keyAt, now: after(6), every: .oneWeek))
        XCTAssertFalse(allows(.connect, last: keyAt, now: keyAt, every: .oneDay))
        XCTAssertFalse(allows(.connect, last: keyAt, now: after(400), every: .never))
        XCTAssertFalse(allows(.connect, last: keyAt, now: after(29), every: .oneMonth))
    }

    /// A change already begun is finished with every interval, Never included: its reply may be lost and IVPN may
    /// already accept only the new key, so nothing waits on an age.
    func testPendingChangeIsFinishedEvenWithNever() {
        for every in RenewalSchedule.allCases {
            for trigger in [RenewalSchedule.Trigger.connect, .healthCheck] {
                XCTAssertTrue(allows(trigger, pending: true, last: keyAt, now: keyAt, every: every))
            }
        }
    }

    /// IVPN gives every sign-in a quantum-safe key, so a Mac without one takes a new pair on the next connect even with
    /// renewal off (Android's `due`: `a.psk == null`, `Ivpn.kt:251`). The health round still starts nothing, and a key
    /// IVPN did give waits for its interval.
    func testMissingQuantumKeyRenewsOnConnect() {
        for every in RenewalSchedule.allCases {
            XCTAssertTrue(allows(.connect, keyMissing: true, last: keyAt, now: keyAt, every: every))
            XCTAssertFalse(allows(.healthCheck, keyMissing: true, last: keyAt, now: keyAt, every: every))
        }
        XCTAssertFalse(allows(.connect, last: keyAt, now: keyAt, every: .oneMonth))
    }

    /// IVPN postpones a change it refused, and a health round must not retry it: only the next connect does (Android's
    /// `finishOnly && (!resumed || a.pending?.postponed == true)`, `Ivpn.kt:225`).
    func testHealthCheckLeavesAPostponedChangeToTheNextConnect() {
        XCTAssertFalse(allows(.healthCheck, pending: true, postponed: true, last: keyAt, now: after(1), every: .oneWeek))
        XCTAssertTrue(allows(.connect, pending: true, postponed: true, last: keyAt, now: after(1), every: .oneWeek))
        // The same change before IVPN postponed it is finished by either trigger.
        XCTAssertTrue(allows(.healthCheck, pending: true, last: keyAt, now: after(1), every: .oneWeek))
        // Nor does a postponed change come back through the missing-key rule, which starts nothing on a health round.
        XCTAssertFalse(allows(.healthCheck, pending: true, postponed: true, keyMissing: true,
                              last: keyAt, now: after(400), every: .never))
    }

    func testStoredChoicesDriveSchedule() {
        let choices: [(String, RenewalSchedule, Int?)] = [
            ("1", .oneDay, 1), ("3", .threeDays, 3), ("7", .oneWeek, 7),
            ("14", .twoWeeks, 14), ("30", .oneMonth, 30), ("off", .never, nil),
        ]
        for provider in ["ivpn", "airvpn"] {
            for (value, choice, days) in choices {
                var setup = Setup()
                setup.opts = [provider: ["port": "auto"]]
                setup.setRenewalInterval(choice, for: provider)
                XCTAssertEqual(setup.opts[provider], ["port": "auto", "rotate": value])
                XCTAssertEqual(setup.renewalInterval(for: provider), choice)
                let elapsed = days.map { Double($0) } ?? 365
                XCTAssertFalse(RenewalSchedule.allows(.connect, pending: false, pendingPostponed: false,
                                                      missingQuantumKey: false, last: keyAt,
                                                      now: after(elapsed).addingTimeInterval(-1), setup: setup,
                                                      provider: provider))
                XCTAssertEqual(RenewalSchedule.allows(.connect, pending: false, pendingPostponed: false,
                                                      missingQuantumKey: false, last: keyAt, now: after(elapsed),
                                                      setup: setup, provider: provider), days != nil)
            }
        }
    }

    func testMissingOptionsUseProviderDefaults() {
        var setup = Setup()
        XCTAssertEqual(setup.renewalInterval(for: "ivpn"), .oneWeek)
        XCTAssertEqual(setup.renewalInterval(for: "airvpn"), .never)
        setup.opts = ["ivpn": ["port": "auto"], "mullvad": ["rotate": "1"]]
        XCTAssertEqual(setup.renewalInterval(for: "ivpn"), .oneWeek)
        XCTAssertEqual(setup.renewalInterval(for: "mullvad"), .never)
        setup.setRenewalInterval(.oneDay, for: "proton")
        XCTAssertNil(setup.opts["proton"])
    }

    func testInvalidOptionsUseProviderDefaults() {
        for invalid in ["", "0", "2", "07", " 7 ", "oneWeek", "OFF"] {
            var setup = Setup()
            setup.opts = ["ivpn": ["rotate": invalid], "airvpn": ["rotate": invalid]]
            XCTAssertEqual(setup.renewalInterval(for: "ivpn"), .oneWeek)
            XCTAssertEqual(setup.renewalInterval(for: "airvpn"), .never)
        }
    }

    func testRenewalOptionsRoundTripInExistingSetupCodec() throws {
        var setup = Setup()
        setup.opts = ["ivpn": ["port": "auto"], "airvpn": ["port": "auto"]]
        let encoder = JSONEncoder()
        let before = try XCTUnwrap(JSONSerialization.jsonObject(with: encoder.encode(setup)) as? [String: Any])
        setup.setRenewalInterval(.never, for: "ivpn")
        setup.setRenewalInterval(.twoWeeks, for: "airvpn")
        let bytes = try encoder.encode(setup)
        let saved = try XCTUnwrap(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
        XCTAssertEqual(saved["version"] as? Int, before["version"] as? Int)
        XCTAssertEqual(saved["opts"] as? [String: [String: String]],
                       ["ivpn": ["port": "auto", "rotate": "off"], "airvpn": ["port": "auto", "rotate": "14"]])
        let restored = try JSONDecoder().decode(Setup.self, from: bytes)
        XCTAssertEqual(restored.opts, setup.opts)
        XCTAssertEqual(restored.renewalInterval(for: "ivpn"), .never)
        XCTAssertEqual(restored.renewalInterval(for: "airvpn"), .twoWeeks)
    }
}
