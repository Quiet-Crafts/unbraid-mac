import Foundation
import Synchronization
import XCTest

final class TsPingPathTests: XCTestCase {
    private static let target = TsPingTarget(peer: "fake-node", address: "100.64.0.10")

    func testReplacingTheSamePeerClosesBeforeOpeningAndDropsOldEvents() {
        let fake = FakeEngine()
        let queue = fake.makeQueue()
        let first = UUID(), second = UUID()
        fake.start(first, queue: queue)
        fake.start(second, queue: queue)
        queue.stop(first)
        fake.emit(.reply(ms: 2, direct: false, peerRelay: "", region: "ams"), from: first)
        fake.emit(.reply(ms: 3, direct: true, peerRelay: "", region: ""), from: second)
        queue.drain()
        XCTAssertEqual(fake.actions, [.open(first), .accepted(true), .close(first), .event(.cancelled),
                                      .open(second), .accepted(true),
                                      .event(.reply(ms: 3, direct: true, peerRelay: "", region: ""))])
    }

    func testStoppingEngineClosesItsProbeAndDropsLateReplies() {
        let fake = FakeEngine()
        let queue = fake.makeQueue()
        let id = UUID()
        fake.start(id, queue: queue)
        queue.stop(engine: 7)
        fake.emit(.reply(ms: 2, direct: true, peerRelay: "", region: ""), from: id)
        queue.drain()
        XCTAssertEqual(fake.actions, [.open(id), .accepted(true), .close(id), .event(.cancelled)])
    }

    func testDisconnectedAttemptDoesNotOpen() {
        let fake = FakeEngine()
        let queue = fake.makeQueue()
        fake.start(UUID(), queue: queue, connected: false)
        XCTAssertEqual(fake.actions, [.accepted(false)])
    }

    func testCancelledWhileWaitingForEngineNeverOpens() {
        let fake = FakeEngine()
        let queue = fake.makeQueue()
        let id = UUID()
        let wait = EngineWait()
        fake.start(id, queue: queue, wait: wait)
        XCTAssertEqual(wait.entered.wait(timeout: .now() + .seconds(2)), .success)
        queue.stop(id)
        wait.resume.signal()
        queue.drain()
        XCTAssertEqual(fake.actions, [.accepted(false)])
    }

    func testExpiredWhileWaitingForEngineNeverOpens() {
        let fake = FakeEngine()
        let queue = fake.makeQueue()
        let wait = EngineWait()
        fake.start(UUID(), queue: queue, wait: wait)
        XCTAssertEqual(wait.entered.wait(timeout: .now() + .seconds(2)), .success)
        fake.elapseTenSeconds()
        wait.resume.signal()
        queue.drain()
        XCTAssertEqual(fake.actions, [.accepted(false)])
    }

    func testOnlyNewestPendingStartForAConnectionReachesEngine() {
        let fake = FakeEngine()
        let queue = fake.makeQueue()
        let blocker = UUID(), connection = UUID(), latest = UUID()
        let wait = EngineWait()
        fake.start(blocker, queue: queue, wait: wait)
        XCTAssertEqual(wait.entered.wait(timeout: .now() + .seconds(2)), .success)
        for _ in 0..<20 {
            fake.start(UUID(), queue: queue, connection: connection, drain: false)
        }
        fake.start(latest, queue: queue, connection: connection, drain: false)
        XCTAssertEqual(fake.actions, Array(repeating: .accepted(false), count: 20))
        wait.resume.signal()
        queue.drain()
        XCTAssertEqual(Array(fake.actions.suffix(6)),
                       [.open(blocker), .accepted(true), .close(blocker), .event(.cancelled),
                        .open(latest), .accepted(true)])
        XCTAssertEqual(fake.cancelledTimers, 1)
    }

    func testRepeatedStopDropsPendingStartAndCancelsActiveTimerOnce() {
        let fake = FakeEngine()
        let queue = fake.makeQueue()
        let blocker = UUID(), pending = UUID()
        let wait = EngineWait()
        fake.start(blocker, queue: queue, wait: wait)
        XCTAssertEqual(wait.entered.wait(timeout: .now() + .seconds(2)), .success)
        fake.start(pending, queue: queue, drain: false)
        queue.stop(pending)
        queue.stop(pending)
        XCTAssertEqual(fake.actions, [.accepted(false)])
        wait.resume.signal()
        queue.drain()
        queue.stop(blocker)
        queue.stop(blocker)
        queue.drain()
        XCTAssertEqual(fake.actions, [.accepted(false), .open(blocker), .accepted(true),
                                      .close(blocker), .event(.cancelled)])
        XCTAssertEqual(fake.cancelledTimers, 1)
    }

    func testThreeRepliesAreKeptThenTimeoutAtTenSeconds() {
        let fake = FakeEngine()
        let queue = fake.makeQueue()
        let id = UUID()
        fake.start(id, queue: queue)
        XCTAssertEqual(fake.deadline?.uptimeNanoseconds, FakeEngine.startTime + 10_000_000_000)
        let replies: [TsPingWire] = (1...3).map { .reply(ms: $0, direct: true, peerRelay: "", region: "") }
        for reply in replies { fake.emit(reply, from: id) }
        queue.drain()
        fake.advanceToDeadline()
        queue.drain()
        XCTAssertEqual(fake.actions, [.open(id), .accepted(true)] + replies.map { .event($0) } +
                       [.close(id), .event(.timeout)])
    }

    @MainActor func testTransportSendsSelectedIdentityAndMapsTheXPCStream() throws {
        var request: TsPingTarget?
        var receive: ((TsPingWire) -> Void)?
        var lost: (() -> Void)?
        var closed = 0
        let transport = XPCPingTransport(target: Self.target, connected: { true }) { target, event, ended in
            request = target
            receive = event
            lost = ended
            return { closed += 1 }
        }
        var replies: [TsPing.Reply] = []
        var endings: [TsPing.StreamEnd] = []
        let session = try transport.open(Self.target.address, reply: { replies.append($0) }, end: { endings.append($0) })
        XCTAssertEqual(request, Self.target)
        for event: TsPingWire in [.reply(ms: 2, direct: true, peerRelay: "ignored", region: ""),
                                  .reply(ms: 3, direct: false, peerRelay: "relay", region: ""),
                                  .reply(ms: 4, direct: false, peerRelay: "", region: "ams"), .timeout] {
            receive?(try JSONDecoder().decode(TsPingWire.self, from: JSONEncoder().encode(event)))
        }
        XCTAssertEqual(replies, [.answer(ms: 2, path: .direct), .answer(ms: 3, path: .peerRelay("relay")),
                                 .answer(ms: 4, path: .region("ams"))])
        XCTAssertTrue(endings.isEmpty)
        session.close()
        receive?(.reply(ms: 9, direct: true, peerRelay: "", region: ""))
        lost?()
        XCTAssertEqual(closed, 1)
        XCTAssertEqual(replies.count, 3)
        XCTAssertTrue(endings.isEmpty)
    }

    @MainActor func testTransportRefusesDisconnectedAndMismatchedAddress() {
        for (address, connected) in [(Self.target.address, false), ("100.64.0.11", true)] {
            let transport = XPCPingTransport(target: Self.target, connected: { connected }) { _, _, _ in
                XCTFail("Opened a refused attempt")
                return {}
            }
            XCTAssertThrowsError(try transport.open(address, reply: { _ in }, end: { _ in }))
        }
    }

    private nonisolated final class EngineWait: Sendable {
        let entered = DispatchSemaphore(value: 0)
        let resume = DispatchSemaphore(value: 0)

        func block() {
            entered.signal()
            _ = resume.wait(timeout: .now() + .seconds(5))
        }
    }

    private nonisolated final class FakeEngine: Sendable {
        enum Action: Equatable, Sendable {
            case open(UUID), close(UUID), accepted(Bool), event(TsPingWire)
        }

        static let startTime: UInt64 = 1_000_000_000

        private struct State {
            var actions: [Action] = []
            var callbacks: [UUID: @Sendable (TsPingWire) -> Void] = [:]
            var time = DispatchTime(uptimeNanoseconds: FakeEngine.startTime)
            var timer: (DispatchTime, @Sendable () -> Void)?
            var cancelledTimers = 0
        }
        private let state = Mutex(State())

        var actions: [Action] { state.withLock { $0.actions } }
        var deadline: DispatchTime? { state.withLock { $0.timer?.0 } }
        var cancelledTimers: Int { state.withLock { $0.cancelledTimers } }

        func makeQueue() -> TunnelPingQueue {
            TunnelPingQueue(now: { self.state.withLock { $0.time } },
                            schedule: { deadline, run in
                                self.state.withLock { $0.timer = (deadline, run) }
                                return {
                                    self.state.withLock { $0.timer = nil; $0.cancelledTimers += 1 }
                                }
                            })
        }

        func start(_ id: UUID, queue: TunnelPingQueue, connected: Bool = true, connection: UUID? = nil,
                   wait: EngineWait? = nil, drain: Bool = true) {
            queue.start(connection ?? id, engine: 7, target: TsPingPathTests.target, isCurrent: { connected },
                        open: { _, mayOpen, receive in
                wait?.block()
                guard mayOpen() else { return nil }
                self.state.withLock {
                    $0.actions.append(.open(id))
                    $0.callbacks[id] = receive
                }
                return { self.state.withLock { $0.actions.append(.close(id)) } }
            }, event: { event in self.state.withLock { $0.actions.append(.event(event)) } },
               accepted: { ok in self.state.withLock { $0.actions.append(.accepted(ok)) } })
            if wait == nil && drain { queue.drain() }
        }

        func elapseTenSeconds() {
            state.withLock { $0.time = $0.time + .seconds(10) }
        }

        func emit(_ event: TsPingWire, from id: UUID) {
            state.withLock { $0.callbacks[id] }?(event)
        }

        func advanceToDeadline() {
            let fire = state.withLock {
                guard let timer = $0.timer else { return nil as (@Sendable () -> Void)? }
                $0.time = timer.0
                $0.timer = nil
                return timer.1
            }
            fire?()
        }
    }
}
