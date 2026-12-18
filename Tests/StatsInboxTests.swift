import XCTest

final class StatsInboxTests: XCTestCase {
    func testLateSampleAndDisconnectCannotReplaceANewSubscription() throws {
        let inbox = StatsInbox()
        let start = Date.now
        let first = Live.Session(connected: start)
        let next = Live.Session(connected: start)
        let now = ContinuousClock.now
        var reading = Live(downNow: 8_000_000)
        reading.stamp(first, generation: 0, received: now)
        XCTAssertTrue(reading.belongs(to: first, connected: start, generation: inbox.currentGeneration))
        XCTAssertFalse(reading.belongs(to: next, connected: start, generation: inbox.currentGeneration))
        XCTAssertFalse(reading.belongs(to: first, connected: start.addingTimeInterval(1), generation: inbox.currentGeneration))
        inbox.advance(to: 1)
        inbox.send(.status(gen: 1))
        inbox.send(.lost(gen: 0))
        inbox.send(.events(gen: 0, [], reset: false))
        let fresh = try XCTUnwrap(inbox.take())
        XCTAssertEqual(fresh.message.generation, 1)
        XCTAssertNil(inbox.take())
        XCTAssertFalse(reading.belongs(to: first, connected: start, generation: inbox.currentGeneration))
        reading.stamp(first, generation: 1, received: fresh.received)
        XCTAssertTrue(reading.belongs(to: first, connected: start, generation: inbox.currentGeneration))
        XCTAssertEqual(reading.sampledAt, fresh.received)
        reading.stamp(first, generation: 1, received: nil)
        XCTAssertNil(MenuRates(reading, since: now, now: .now))
    }

    func testDelayedSampleCannotCrossAMenuSubscription() throws {
        let inbox = StatsInbox(capacity: 2)
        inbox.send(.status(gen: 0))
        let renewed = ContinuousClock.now.advanced(by: .nanoseconds(1))
        let delayed = try XCTUnwrap(inbox.take())
        XCTAssertLessThan(delayed.received, renewed)
        let old = Live(downNow: 8_000_000, sampledAt: delayed.received)
        XCTAssertNil(MenuRates(old, since: renewed, now: renewed))
    }

    func testBackpressurePreservesDeltasAndBatchBoundaries() async {
        let inbox = StatsInbox(capacity: 2)
        DispatchQueue.global().async {
            for i in 0..<200 {
                let e = Ledger.Ev(kind: .update, id: "\(i)", delta: Traffic(up: 2, down: 3), path: "", closed: false, created: 0, own: false)
                inbox.send(.events(gen: 0, [e], reset: i == 0))
                inbox.send(.status(gen: 0))
            }
        }
        var ids: [String] = [], bytes: Int64 = 0, resets = 0
        for await _ in inbox.wakeups {
            while let message = inbox.next() {
                if case .events(_, let events, let reset) = message {
                    ids += events.map(\.id)
                    bytes += events.reduce(0) { $0 + $1.delta.total }
                    if reset { resets += 1 }
                }
            }
            if ids.count == 200 { break }
        }
        XCTAssertEqual(ids, (0..<200).map(String.init))
        XCTAssertEqual(bytes, 1000)
        XCTAssertEqual(resets, 1)
    }

    func testCoalescesControlsAndDropsOldGenerations() {
        let inbox = StatsInbox()
        for _ in 0..<1000 { inbox.send(.status(gen: 0)) }
        guard case .status(0) = inbox.next() else { return XCTFail("Missing status") }
        XCTAssertNil(inbox.next())
        inbox.advance(to: 1)
        inbox.send(.events(gen: 0, [], reset: true))
        inbox.send(.status(gen: 0))
        inbox.send(.retry(gen: 1))
        guard case .retry(1) = inbox.next() else { return XCTFail("Missing current retry") }
        XCTAssertNil(inbox.next())
    }

    func testGenerationChangeReleasesBlockedProducer() async {
        let inbox = StatsInbox(capacity: 1)
        inbox.send(.events(gen: 0, [], reset: false))
        let done = expectation(description: "Producer released")
        DispatchQueue.global().async {
            inbox.send(.events(gen: 0, [], reset: false))
            done.fulfill()
        }
        inbox.advance(to: 1)
        await fulfillment(of: [done], timeout: 2)
        XCTAssertNil(inbox.next())
    }
}
