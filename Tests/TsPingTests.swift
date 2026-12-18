import AppKit
import XCTest

/// The ping attempt, ported from Android `app/src/test/java/app/unbraid/TsPingTest.kt`: one attempt at a time, five
/// replies or one ten-second deadline, an attempt that a newer one replaced never writing again, and the session
/// behind it opened and closed once. Wording is not decided here (D-5's board): the model names what happened.
///
/// The clock is also the queue: a close that a session's own callback asks for is handed to the clock's next turn
/// (`soon`), as Android hands it to its worker, so `nextTurn()` is what runs it — never the callback itself.
final class TsPingTests: XCTestCase {
    private typealias Ping = TsPing

    private let t0 = ContinuousClock.now
    private func at(_ seconds: Double) -> ContinuousClock.Instant { t0 + .seconds(seconds) }
    private func reply(_ ms: Int = 23, _ path: Ping.Path? = nil) -> Ping.Reply { .answer(ms: ms, path: path) }

    @MainActor private final class FakePingXPC {
        let target = TsPingTarget(peer: "peer-id", address: "100.64.0.2")
        private(set) var requests: [TsPingTarget] = []
        private(set) var stops = 0
        var receive: (@MainActor (TsPingWire) -> Void)?
        var lost: (@MainActor () -> Void)?

        func setup(clock: FakeClock) -> PingSetup {
            let transport = XPCPingTransport(target: target, connected: { true }) { target, event, lost in
                self.requests.append(target)
                self.receive = event
                self.lost = lost
                return { self.stops += 1 }
            }
            return PingSetup(transport: transport, clock: clock)
        }
    }

    @MainActor func testProductionPingGateOffersSetupWithoutOpeningXPC() {
        let xpc = FakePingXPC()
        var setups = 0
        let setup = PingSetup.gated {
            setups += 1
            return xpc.setup(clock: FakeClock())
        }
        XCTAssertNotNil(setup)
        XCTAssertEqual(setups, 1)
        XCTAssertEqual(xpc.requests, [])
        XCTAssertEqual(xpc.stops, 0)
        XCTAssertNil(PingSetup.gated(offered: false) {
            XCTFail("The closed gate must skip setup")
            return xpc.setup(clock: FakeClock())
        })
    }

    @MainActor func testProductionIdentityRechecksTheCurrentDirectory() {
        let address = "192.0.2.3"
        let reference = TailnetDevices.Reference(id: "peer", group: .other)
        func session(epoch: Int = 1, id: String = "peer", ipv4: String = " 192.0.2.3 ") -> TailnetDevices.Session {
            let peer = EngineWire.Devices.Device(id: id, name: "nas", os: "", ipv4: ipv4,
                                                online: true, lastSeen: 0, exitOption: false)
            return .init(epoch: epoch, devices: .init(owners: [.init(devices: [peer])]))
        }
        var current: TailnetDevices.Session? = session()
        let permitsPing = DeviceDetails.pingIdentity(current: { current }, epoch: 1,
                                                    reference: reference, address: address)
        XCTAssertTrue(permitsPing())
        current = session(epoch: 2)
        XCTAssertFalse(permitsPing())
        current = session(id: "replacement")
        XCTAssertFalse(permitsPing())
        current = session(ipv4: "192.0.2.4")
        XCTAssertFalse(permitsPing())
        current = nil
        XCTAssertFalse(permitsPing())
    }

    @MainActor func testVPNStopBeforeStreamLossUsesVPNStoppedEnding() {
        let xpc = FakePingXPC()
        let clock = FakeClock()
        let setup = xpc.setup(clock: clock)
        var connected = true
        let bridge = PingBridge(transport: setup.transport, clock: clock, isConnected: { connected })
        bridge.ping(peer: "nas", address: xpc.target.address)
        connected = false
        xpc.lost?()
        XCTAssertEqual(bridge.attempt?.ending, .vpnStopped)
        XCTAssertEqual(bridge.attempt?.replies, [])
        clock.nextTurn()
        XCTAssertEqual(xpc.stops, 1)
    }

    @MainActor func testDeinitClosesAnOpenPing() {
        let xpc = FakePingXPC()
        let clock = FakeClock()
        let setup = xpc.setup(clock: clock)
        var bridge: PingBridge? = PingBridge(transport: setup.transport, clock: clock)
        bridge?.ping(peer: "nas", address: xpc.target.address)
        XCTAssertEqual(xpc.requests, [xpc.target])
        XCTAssertNotNil(clock.waiting)
        bridge = nil
        XCTAssertEqual(xpc.stops, 1)
        XCTAssertNil(clock.waiting)
    }

    @MainActor func testWireTimeoutKeepsRepliesAndClosesAtTheAttemptDeadline() throws {
        let xpc = FakePingXPC()
        let clock = FakeClock()
        let setup = try XCTUnwrap(PingSetup.gated(offered: true) { xpc.setup(clock: clock) })
        let bridge = PingBridge(transport: setup.transport, clock: setup.clock)
        XCTAssertEqual(xpc.requests, [])
        bridge.ping(peer: "Device label", address: xpc.target.address)
        XCTAssertEqual(xpc.requests, [xpc.target])
        xpc.receive?(.reply(ms: 12, direct: false, peerRelay: "", region: "ams"))
        xpc.receive?(.timeout)
        xpc.receive?(.reply(ms: 13, direct: true, peerRelay: "", region: ""))
        xpc.lost?()
        clock.fire()
        XCTAssertEqual(bridge.attempt?.ending, .deadline)
        XCTAssertEqual(bridge.attempt?.replies, [reply(12, .region("ams"))])
        XCTAssertEqual(xpc.stops, 1)
    }

    @MainActor func testStoppingXPCPingClosesOnceAndIgnoresLateEvents() throws {
        let xpc = FakePingXPC()
        let clock = FakeClock()
        let setup = try XCTUnwrap(PingSetup.gated(offered: true) { xpc.setup(clock: clock) })
        let bridge = PingBridge(transport: setup.transport, clock: setup.clock)
        bridge.ping(peer: "Device label", address: xpc.target.address)
        XCTAssertEqual(xpc.requests, [xpc.target])
        bridge.stop()
        bridge.stop()
        xpc.receive?(.reply(ms: 12, direct: true, peerRelay: "", region: ""))
        xpc.receive?(.timeout)
        xpc.lost?()
        XCTAssertEqual(xpc.stops, 1)
        XCTAssertNil(clock.waiting)
        XCTAssertEqual(bridge.attempt?.ending, .closed)
        XCTAssertEqual(bridge.attempt?.replies, [])
    }

    @MainActor func testRapidSecondPingClickDoesNotStopTheAttempt() {
        let xpc = FakePingXPC()
        let clock = FakeClock()
        let setup = xpc.setup(clock: clock)
        let bridge = PingBridge(transport: setup.transport, clock: clock)

        bridge.activate(peer: "nas", address: xpc.target.address, stopping: false)
        bridge.activate(peer: "nas", address: xpc.target.address, stopping: true)
        XCTAssertEqual(xpc.requests, [xpc.target])
        XCTAssertEqual(xpc.stops, 0)
        XCTAssertEqual(bridge.attempt?.running, true)

        clock.advance(.seconds(NSEvent.doubleClickInterval))
        bridge.activate(peer: "nas", address: xpc.target.address, stopping: true)
        XCTAssertEqual(xpc.stops, 1)
        XCTAssertEqual(bridge.attempt?.ending, .closed)
    }

    @MainActor func testExtensionCancelAndStreamLossKeepRepliesWithoutARefusal() {
        for cancelled in [true, false] {
            let xpc = FakePingXPC()
            let clock = FakeClock()
            let setup = xpc.setup(clock: clock)
            let bridge = PingBridge(transport: setup.transport, clock: clock)
            bridge.ping(peer: "nas", address: xpc.target.address)
            xpc.receive?(.reply(ms: 12, direct: true, peerRelay: "", region: ""))
            if cancelled { xpc.receive?(.cancelled) } else { xpc.lost?() }

            XCTAssertEqual(bridge.attempt?.running, false)
            XCTAssertEqual(bridge.attempt?.replies, [reply(12, .direct)])
            clock.nextTurn()
            XCTAssertEqual(xpc.stops, 1)
        }
    }

    @MainActor func testEachAcceptedReplyIsAnnouncedEvenWithIdenticalText() {
        let xpc = FakePingXPC()
        let clock = FakeClock()
        let setup = xpc.setup(clock: clock)
        var announcements: [String] = []
        let bridge = PingBridge(transport: setup.transport, clock: clock, announceReply: { announcements.append($0) })
        bridge.ping(peer: "nas", address: xpc.target.address)
        for _ in 0..<2 { xpc.receive?(.reply(ms: 12, direct: true, peerRelay: "", region: "")) }
        bridge.stop()
        xpc.receive?(.reply(ms: 12, direct: true, peerRelay: "", region: ""))
        XCTAssertEqual(announcements, ["12 ms · direct", "12 ms · direct"])
    }

    /// The clock, held: its instant only moves when the test moves it, and its deadline only fires when the test fires
    /// it. Its turns wait in a queue until the test runs them.
    @MainActor private final class FakeClock: TsPingClock {
        private final class Tick: TsPingTick {
            let after: Duration
            var work: (@MainActor () -> Void)?
            init(_ after: Duration, _ work: @escaping @MainActor () -> Void) {
                self.after = after
                self.work = work
            }
            func cancel() { work = nil }
        }

        private let start = ContinuousClock.now
        private var offset: Duration = .zero
        private var ticks: [Tick] = []
        private var turns: [@MainActor () -> Void] = []

        var now: ContinuousClock.Instant { start + offset }

        func after(_ delay: Duration, _ work: @escaping @MainActor () -> Void) -> any TsPingTick {
            let tick = Tick(delay, work)
            ticks.append(tick)
            return tick
        }

        func soon(_ work: @escaping @MainActor () -> Void) { turns.append(work) }

        /// Every deadline asked for, in seconds, whether it fired, was called off or still waits.
        var schedules: [Duration] { ticks.map(\.after) }
        /// The deadline still waiting, if one is; nil once it fired or was called off.
        var waiting: Duration? { ticks.last(where: { $0.work != nil })?.after }
        /// The work handed to the next turn and not run yet.
        var pending: Int { turns.count }

        /// Moves the clock without firing anything: a slow setup, or a reply that takes its time.
        func advance(_ by: Duration) { offset += by }

        /// The deadline coming, as the clock would: its instant moves to it, then it runs.
        func fire() {
            guard let tick = ticks.last(where: { $0.work != nil }) else { return XCTFail("no deadline waiting") }
            let work = tick.work
            tick.work = nil
            offset += tick.after
            work?()
        }

        /// The turns handed over, in the order they came — Android's test worker drained the same way.
        func nextTurn() {
            while !turns.isEmpty { turns.removeFirst()() }
        }
    }

    /// The engine's sessions: the order they were opened and closed in, how each one reaches its attempt, and whether
    /// a close ran from inside one of its own callbacks, which the session contract forbids.
    @MainActor private final class FakeTransport: TsPingTransport {
        private struct Refused: Error {}

        private final class Session: TsPingSession {
            private let closed: () -> Void
            init(_ closed: @escaping () -> Void) { self.closed = closed }
            func close() { closed() }
        }

        var refuse = false
        /// Something the engine does while it opens: a slow open, which must not push the deadline out.
        var duringOpen: (@MainActor () -> Void)?
        private(set) var events: [String] = []
        private(set) var closes = 0
        /// Whether one of the session's own callbacks is running now.
        private var inCallback = false
        /// Whether a session closed from inside its own callback: what a blocking transport deadlocks on.
        private(set) var closedFromCallback = false
        private var replies: [String: @MainActor (Ping.Reply) -> Void] = [:]
        private var ends: [String: @MainActor (Ping.StreamEnd) -> Void] = [:]

        func open(_ address: String, reply: @escaping @MainActor (Ping.Reply) -> Void,
                  end: @escaping @MainActor (Ping.StreamEnd) -> Void) throws -> any TsPingSession {
            if refuse { throw Refused() }
            events.append("open \(address)")
            replies[address] = reply
            ends[address] = end
            duringOpen?()
            return Session { [unowned self] in
                self.events.append("close \(address)")
                self.closes += 1
                if self.inCallback { self.closedFromCallback = true }
            }
        }

        /// A reply, as the engine's receive loop delivers one.
        func answer(_ address: String, _ reply: Ping.Reply) {
            inCallback = true
            defer { inCallback = false }
            replies[address]?(reply)
        }
        /// The engine's own error, as its receive loop gives up.
        func giveUp(_ address: String, _ why: String) {
            inCallback = true
            defer { inCallback = false }
            ends[address]?(.failed(why))
        }
    }

    // MARK: the attempt itself

    func testAnOldAttemptNeverUpdatesANewOne() {
        var model = Ping.Model()
        let a = model.start(peer: "pc", address: "100.64.0.2", now: t0)
        let b = model.start(peer: "nas", address: "100.64.0.3", now: t0)
        XCTAssertGreaterThan(b, a)
        XCTAssertFalse(model.note(reply(), token: a))
        XCTAssertEqual(model.attempt?.peer, "nas")
        XCTAssertEqual(model.attempt?.address, "100.64.0.3")
        XCTAssertEqual(model.attempt?.replies, [])
        XCTAssertEqual(model.attempt?.running, true)
        // The attempt running now is the one that counts.
        XCTAssertFalse(model.note(reply(23, .direct), token: b))
        XCTAssertEqual(model.attempt?.replies, [reply(23, .direct)])
    }

    func testTheFifthReplyEndsIt() {
        var model = Ping.Model()
        let token = model.start(peer: "pc", address: "100.64.0.2", now: t0)
        for _ in 0..<4 { XCTAssertFalse(model.note(reply(), token: token)) }
        XCTAssertEqual(model.attempt?.running, true)
        XCTAssertTrue(model.note(reply(), token: token)) // the fifth: end it, and close its session now
        XCTAssertEqual(model.attempt?.ending, .full)
        XCTAssertEqual(model.attempt?.replies.count, Ping.maxReplies)
        XCTAssertFalse(model.note(reply(), token: token)) // a sixth is ignored
        XCTAssertEqual(model.attempt?.replies.count, Ping.maxReplies)
    }

    func testAPathSaysDirectPeerRelayOrRegion() {
        XCTAssertEqual(Ping.Path(isDirect: true, peerRelay: "", region: ""), .direct)
        // Direct wins even when the engine also filled in both relay fields: it is the nearest of the three.
        XCTAssertEqual(Ping.Path(isDirect: true, peerRelay: "mac-mini", region: "ams"), .direct)
        XCTAssertEqual(Ping.Path(isDirect: false, peerRelay: "mac-mini", region: "ams"), .peerRelay("mac-mini"))
        XCTAssertEqual(Ping.Path(isDirect: false, peerRelay: " ", region: "ams"), .region("ams"))
        XCTAssertNil(Ping.Path(isDirect: false, peerRelay: "", region: ""))
    }

    func testAStaleDeadlineChangesNothing() {
        var model = Ping.Model()
        let a = model.start(peer: "pc", address: "100.64.0.2", now: t0)
        let b = model.start(peer: "nas", address: "100.64.0.3", now: t0)
        XCTAssertFalse(model.expire(a, now: at(10))) // the attempt it belongs to is no longer the one running
        XCTAssertEqual(model.attempt?.ending, nil)
        XCTAssertEqual(model.isCurrent(b), true)
        XCTAssertTrue(model.expire(b, now: at(10)))
        XCTAssertEqual(model.attempt?.ending, .deadline)
        XCTAssertFalse(model.expire(b, now: at(11))) // a second deadline finds it already ended
    }

    // MARK: the deadline, the close and the engine's error

    @MainActor func testTheDeadlineIsTenSecondsFromTheStartAndKeepsTheReplies() {
        let clock = FakeClock()
        let transport = FakeTransport()
        let pinger = Ping.Pinger(transport: transport, clock: clock)
        pinger.ping(peer: "pc", address: "100.64.0.2")
        XCTAssertEqual(Ping.limit, .seconds(10))
        XCTAssertEqual(clock.schedules, [Ping.limit])
        XCTAssertEqual(pinger.attempt?.deadline, clock.now + Ping.limit)
        transport.answer("100.64.0.2", reply())
        transport.answer("100.64.0.2", reply())
        XCTAssertEqual(clock.schedules, [Ping.limit]) // one deadline from the start, not one per reply
        XCTAssertEqual(clock.waiting, Ping.limit)
        clock.fire()
        let attempt = pinger.attempt
        XCTAssertEqual(attempt?.ending, .deadline)
        XCTAssertEqual(attempt?.replies.count, 2) // what came back stays
        XCTAssertEqual(transport.events, ["open 100.64.0.2", "close 100.64.0.2"])
        XCTAssertNil(clock.waiting)
    }

    @MainActor func testLateFifthReplyBeforeTimerFiresEndsAtDeadline() {
        let clock = FakeClock()
        let transport = FakeTransport()
        let pinger = Ping.Pinger(transport: transport, clock: clock)
        let address = "100.64.0.2"
        let replies = (20..<24).map { reply($0) }
        pinger.ping(peer: "pc", address: address)
        for answer in replies { transport.answer(address, answer) }

        clock.advance(Ping.limit + .seconds(1))
        XCTAssertEqual(pinger.attempt?.running, true)
        transport.answer(address, reply(99))

        XCTAssertEqual(pinger.attempt?.replies, replies)
        XCTAssertEqual(pinger.attempt?.ending, .deadline)
        XCTAssertEqual(transport.closes, 0)
        clock.nextTurn()
        XCTAssertEqual(transport.closes, 1)
        XCTAssertNil(clock.waiting)
    }

    @MainActor func testASlowOpenDoesNotPushTheDeadlineOut() {
        let clock = FakeClock()
        let transport = FakeTransport()
        let pinger = Ping.Pinger(transport: transport, clock: clock)
        let start = clock.now
        transport.duringOpen = { clock.advance(.seconds(3)) } // a slow engine: three of the ten seconds gone
        pinger.ping(peer: "pc", address: "100.64.0.2")
        XCTAssertEqual(clock.now, start + .seconds(3))
        XCTAssertEqual(pinger.attempt?.deadline, start + Ping.limit) // ten seconds from the start, not from the open
        XCTAssertEqual(clock.schedules, [.seconds(7)]) // what is left of them, so the timer cannot fire late
        transport.answer("100.64.0.2", reply())
        clock.fire()
        XCTAssertEqual(clock.now, start + Ping.limit) // it came at the deadline, not three seconds after it
        XCTAssertEqual(pinger.attempt?.ending, .deadline)
        XCTAssertEqual(pinger.attempt?.replies.count, 1)
        XCTAssertEqual(transport.events, ["open 100.64.0.2", "close 100.64.0.2"])
    }

    @MainActor func testCancelAfterTheDeadlineNeverReportsAReply() {
        let clock = FakeClock()
        let transport = FakeTransport()
        let pinger = Ping.Pinger(transport: transport, clock: clock)
        pinger.ping(peer: "pc", address: "100.64.0.2")
        clock.fire()
        XCTAssertEqual(pinger.attempt?.ending, .deadline) // a deadline, never "offline" and never a cancel
        XCTAssertEqual(pinger.attempt?.replies, [])
        transport.answer("100.64.0.2", reply()) // the engine's answer, arriving after the deadline
        XCTAssertEqual(pinger.attempt?.replies, [])
        XCTAssertEqual(pinger.attempt?.ending, .deadline)
        XCTAssertEqual(transport.closes, 1)
    }

    @MainActor func testAnEngineErrorEndsItAtOnce() {
        let clock = FakeClock()
        let transport = FakeTransport()
        let pinger = Ping.Pinger(transport: transport, clock: clock)
        pinger.ping(peer: "pc", address: "100.64.0.2")
        transport.giveUp("100.64.0.2", "i/o timeout")
        XCTAssertEqual(pinger.attempt?.ending, .failed) // not the deadline: it ended as the error came
        XCTAssertEqual(pinger.attempt?.replies, [.failed("i/o timeout")])
        XCTAssertEqual(transport.events, ["open 100.64.0.2"]) // its close waits for a turn of its own
        XCTAssertFalse(transport.closedFromCallback) // never from inside the receive loop that failed
        clock.nextTurn()
        XCTAssertEqual(transport.events, ["open 100.64.0.2", "close 100.64.0.2"])
        XCTAssertFalse(transport.closedFromCallback)
        XCTAssertEqual(clock.pending, 0)
        XCTAssertNil(clock.waiting) // and no deadline is left to wait out the ten seconds
    }

    @MainActor func testAPingTheEngineRefusesIsAnErrorNotADeadline() {
        let clock = FakeClock()
        let transport = FakeTransport()
        transport.refuse = true
        let pinger = Ping.Pinger(transport: transport, clock: clock)
        pinger.ping(peer: "pc", address: "100.64.0.2")
        XCTAssertEqual(pinger.attempt?.ending, .failed)
        XCTAssertEqual(pinger.attempt?.running, false)
        XCTAssertEqual(pinger.attempt?.replies, [.failed("the ping didn't start")]) // the one reply Android records
        XCTAssertEqual(transport.events, [])
        XCTAssertNil(clock.waiting)
        XCTAssertEqual(clock.schedules, [])
    }

    @MainActor func testACloseEndsItAndClosesItsSessionOnce() {
        let clock = FakeClock()
        let transport = FakeTransport()
        let pinger = Ping.Pinger(transport: transport, clock: clock)
        pinger.ping(peer: "pc", address: "100.64.0.2")
        pinger.stop(.closed) // the sheet closed
        XCTAssertEqual(pinger.attempt?.ending, .closed) // a cancel, told apart from a deadline
        XCTAssertEqual(transport.events, ["open 100.64.0.2", "close 100.64.0.2"])
        XCTAssertNil(clock.waiting)
        transport.answer("100.64.0.2", reply())
        XCTAssertEqual(pinger.attempt?.replies, [])
        pinger.stop(.closed) // a second close has nothing left to close
        XCTAssertEqual(transport.closes, 1)
    }

    @MainActor func testAVpnStopAndAnEngineReloadEndDistinctly() {
        let clock = FakeClock()
        let transport = FakeTransport()
        let pinger = Ping.Pinger(transport: transport, clock: clock)
        pinger.ping(peer: "pc", address: "100.64.0.2")
        pinger.stop(.vpnStopped)
        XCTAssertEqual(pinger.attempt?.ending, .vpnStopped)
        pinger.ping(peer: "nas", address: "100.64.0.3")
        pinger.stop(.reloaded)
        XCTAssertEqual(pinger.attempt?.ending, .reloaded)
        XCTAssertEqual(transport.events, ["open 100.64.0.2", "close 100.64.0.2",
                                         "open 100.64.0.3", "close 100.64.0.3"])
        XCTAssertNil(clock.waiting)
        XCTAssertEqual(clock.schedules, [Ping.limit, Ping.limit]) // neither stop left a deadline behind
    }

    // MARK: one attempt at a time

    @MainActor func testANewerAttemptClosesTheOlderSessionFirst() {
        let clock = FakeClock()
        let transport = FakeTransport()
        let pinger = Ping.Pinger(transport: transport, clock: clock)
        pinger.ping(peer: "pc", address: "100.64.0.2")
        pinger.ping(peer: "nas", address: "100.64.0.3")
        XCTAssertEqual(transport.events, ["open 100.64.0.2", "close 100.64.0.2", "open 100.64.0.3"])
        XCTAssertEqual(transport.closes, 1)
        XCTAssertEqual(pinger.attempt?.peer, "nas")
        XCTAssertEqual(pinger.attempt?.running, true)
        XCTAssertEqual(clock.waiting, Ping.limit) // the new attempt has a deadline of its own
    }

    @MainActor func testTheFifthReplyClosesItsSession() {
        let clock = FakeClock()
        let transport = FakeTransport()
        let pinger = Ping.Pinger(transport: transport, clock: clock)
        pinger.ping(peer: "pc", address: "100.64.0.2")
        for _ in 0..<4 { transport.answer("100.64.0.2", reply()) }
        XCTAssertEqual(transport.events, ["open 100.64.0.2"]) // four replies: still open
        XCTAssertEqual(pinger.attempt?.running, true)
        transport.answer("100.64.0.2", reply()) // the fifth, from the engine's own receive loop
        XCTAssertEqual(pinger.attempt?.ending, .full)
        XCTAssertEqual(transport.events, ["open 100.64.0.2"]) // never closed from inside its own callback
        XCTAssertFalse(transport.closedFromCallback)
        XCTAssertEqual(clock.pending, 1) // the close waits its turn
        clock.nextTurn()
        XCTAssertEqual(transport.events, ["open 100.64.0.2", "close 100.64.0.2"])
        XCTAssertFalse(transport.closedFromCallback)
        XCTAssertNil(clock.waiting)
    }

    @MainActor func testALateReplyFromAReplacedAttemptChangesNothing() {
        let clock = FakeClock()
        let transport = FakeTransport()
        let pinger = Ping.Pinger(transport: transport, clock: clock)
        pinger.ping(peer: "pc", address: "100.64.0.2")
        transport.answer("100.64.0.2", reply())
        pinger.ping(peer: "nas", address: "100.64.0.3")
        transport.answer("100.64.0.2", reply()) // the replaced attempt's own receive loop
        XCTAssertEqual(pinger.attempt?.peer, "nas")
        XCTAssertEqual(pinger.attempt?.replies, [])
        // The replaced attempt was closed by the start that replaced it, and only that one.
        XCTAssertEqual(transport.events, ["open 100.64.0.2", "close 100.64.0.2", "open 100.64.0.3"])
        XCTAssertEqual(transport.closes, 1)
        XCTAssertEqual(pinger.attempt?.running, true) // the new attempt still runs
        XCTAssertEqual(clock.waiting, Ping.limit) // and keeps its own deadline
    }

    @MainActor func testAReplacedAttemptsCloseLeavesTheNewSessionRunning() {
        let clock = FakeClock()
        let transport = FakeTransport()
        let pinger = Ping.Pinger(transport: transport, clock: clock)
        pinger.ping(peer: "pc", address: "100.64.0.2")
        for _ in 0..<4 { transport.answer("100.64.0.2", reply()) }
        transport.answer("100.64.0.2", reply()) // the fifth: this attempt's close waits its turn
        XCTAssertEqual(clock.pending, 1)
        pinger.ping(peer: "nas", address: "100.64.0.3") // a newer attempt starts before that turn comes
        clock.nextTurn() // the replaced attempt's close, arriving late
        XCTAssertEqual(transport.events, ["open 100.64.0.2", "close 100.64.0.2", "open 100.64.0.3"])
        XCTAssertEqual(transport.closes, 1)
        XCTAssertEqual(pinger.attempt?.address, "100.64.0.3")
        XCTAssertEqual(pinger.attempt?.running, true) // the late close left the new session alone
        XCTAssertEqual(clock.waiting, Ping.limit) // and never called off its deadline
        XCTAssertFalse(transport.closedFromCallback)
    }
}
