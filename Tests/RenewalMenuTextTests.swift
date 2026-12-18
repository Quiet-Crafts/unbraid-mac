import XCTest

/// The words of the "New key" row: the six choices Android lists, and the caption that says when this
/// Mac last got a key and when it gets the next one. The caller supplies every fact, so these tests supply the dates.
final class RenewalMenuTextTests: XCTestCase {
    /// Midnight UTC on a day, so the caption's day cannot slip with the machine's time zone.
    private func day(_ year: Int, _ month: Int, _ dayOfMonth: Int) -> Date {
        var parts = DateComponents()
        parts.year = year; parts.month = month; parts.day = dayOfMonth
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 0)!
        return calendar.date(from: parts)!
    }

    private func ivpn(every: RenewalSchedule = .oneWeek, last: Date? = nil, pending: Bool = false) -> RenewalMenuText? {
        RenewalMenuText(provider: "ivpn", name: "IVPN", every: every, last: last, pending: pending)
    }

    private func airvpn(every: RenewalSchedule = .never, last: Date? = nil, pending: Bool = false) -> RenewalMenuText? {
        RenewalMenuText(provider: "airvpn", name: "AirVPN", every: every, last: last, pending: pending)
    }

    /// Android's six `ROTATE_CHOICES` in its order, each with the label design A's menu shows, title case
    /// asked, and the row's own name.
    func testEveryChoiceHasItsOwnTitle() {
        let text = ivpn()
        XCTAssertEqual(RenewalMenuText.title, "New key")
        XCTAssertEqual(text?.choices.map(\.title),
                       ["Every Day", "Every 3 Days", "Every Week", "Every 2 Weeks", "Every Month", "Never"])
        XCTAssertEqual(text?.choices.map(\.value), RenewalSchedule.allCases)
        // The menu shows the choice the caller passed in, not a default of its own.
        XCTAssertEqual(text?.chosenTitle, "Every Week")
        XCTAssertEqual(ivpn(every: .threeDays)?.chosenTitle, "Every 3 Days")
        XCTAssertEqual(airvpn()?.chosenTitle, "Never")
    }

    /// A provider that never gave this Mac a key (a fresh sign-in, or one whose date nobody knows) says so, and says
    /// what happens next when an interval is chosen.
    func testCaptionWhenNoKeyWasChangedYet() {
        XCTAssertEqual(ivpn(every: .oneWeek)?.caption, "No new key yet · unbraid gives one when it connects")
        XCTAssertEqual(ivpn(every: .oneDay)?.caption, "No new key yet · unbraid gives one when it connects")
        XCTAssertEqual(airvpn(every: .never)?.caption, "Not changed by unbraid")
    }

    /// With a key date the caption gives that date and the first connect that may replace it: one whole interval
    /// later, which is Android's `keyAt + days * 86_400_000` (`Ivpn.kt:251`).
    func testCaptionCountsTheNextChangeFromTheInterval() {
        let last = day(2026, 12, 9)
        XCTAssertEqual(ivpn(every: .oneWeek, last: last)?.caption,
                       "Last changed 9 Dec · next when unbraid connects on or after 16 Dec")
        XCTAssertEqual(ivpn(every: .oneDay, last: last)?.caption,
                       "Last changed 9 Dec · next when unbraid connects on or after 10 Dec")
        XCTAssertEqual(ivpn(every: .threeDays, last: last)?.caption,
                       "Last changed 9 Dec · next when unbraid connects on or after 12 Dec")
        XCTAssertEqual(ivpn(every: .twoWeeks, last: last)?.caption,
                       "Last changed 9 Dec · next when unbraid connects on or after 23 Dec")
        // A month crosses the year: 9 December plus thirty days is 8 January.
        XCTAssertEqual(ivpn(every: .oneMonth, last: last)?.caption,
                       "Last changed 9 Dec · next when unbraid connects on or after 8 Jan")
    }

    /// Never keeps the last change visible and says outright that unbraid will not make another one.
    func testCaptionWhenTheIntervalIsNever() {
        XCTAssertEqual(airvpn(last: day(2026, 12, 9))?.caption, "Last changed 9 Dec · not changed by unbraid")
        XCTAssertEqual(airvpn(every: .never)?.caption, "Not changed by unbraid")
    }

    /// A change already sent whose reply never came is named with its provider, and the promise that it goes on is
    /// Android's `finishOnly` half (`Rotation.kt:11-13`).
    func testPendingChangeSaysTheProviderAndThatItGoesOn() {
        XCTAssertEqual(ivpn(pending: true)?.pending, "IVPN key change pending. unbraid will keep trying.")
        XCTAssertEqual(airvpn(pending: true)?.pending, "AirVPN key change pending. unbraid will keep trying.")
        XCTAssertNil(ivpn()?.pending)
        XCTAssertNil(airvpn()?.pending)
        // The caption still stands beside it.
        XCTAssertEqual(ivpn(every: .oneWeek, last: day(2026, 12, 9), pending: true)?.caption,
                       "Last changed 9 Dec · next when unbraid connects on or after 16 Dec")
    }

    /// The same row closed: the provider page's Advanced settings line summarises the choice and a waiting change, as
    /// it already summarises every other advanced option (`SettingsView.swift:751`).
    func testSummaryForTheClosedAdvancedRow() {
        XCTAssertEqual(ivpn(every: .threeDays)?.summary, "New key: Every 3 Days")
        XCTAssertEqual(ivpn(every: .threeDays, pending: true)?.summary, "New key: Every 3 Days · change pending")
        XCTAssertEqual(airvpn()?.summary, "New key: Never")
    }

    /// Only a provider that can change this Mac's key itself has the row. A key pasted by hand, an imported setup, or a
    /// provider unbraid never renews has no menu at all, as on Android (`Ivpn.kt:311`, `AirVpn.kt:102`).
    func testProvidersThatCannotChangeTheKeyHaveNoMenu() {
        XCTAssertNotNil(ivpn())
        XCTAssertNotNil(airvpn())
        for id in ["mullvad", "proton", "proton-free", "nord", "pia", "windscribe", "manual", "tailscale", ""] {
            XCTAssertNil(RenewalMenuText(provider: id, name: id, every: .never, last: nil, pending: false), id)
        }
    }

    /// The explanation is Android's, with this Mac in place of the phone and unbraid's own name in place of `$APP`.
    func testFooterPerProvider() {
        XCTAssertEqual(ivpn()?.footer,
                       "How often unbraid gives this Mac a new WireGuard and quantum-safe key, when it connects.")
        XCTAssertEqual(airvpn()?.footer,
                       "How often AirVPN gives unbraid's device a new key and tunnel address, when unbraid connects.")
        for text in [ivpn(), airvpn()].compactMap({ $0 }) {
            XCTAssertFalse(text.footer.contains("phone"), text.footer)
        }
    }
}
