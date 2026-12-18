import Foundation

/// The ping attempt behind D-5: one device at a time, five replies or one ten-second deadline, and an attempt that a
/// newer one replaced never writing again. Ported from Android `app/src/main/java/app/unbraid/vpn/TsPing.kt`
/// (`PingReply`, `PingState`, `pingPath`, `Pinger`, `PingRunner`) at Android 0d3e3724 (D-5a).
///
/// The model carries no wording — the board decides it. Android's own lines, for that batch: "23 ms · direct",
/// "23 ms · peer relay mac-mini", "23 ms · relay AMS" (the DERP code upper-cased), "No reply: i/o timeout", and
/// "No answer in 10 s. The device may be asleep or blocking pings." for a deadline with no replies — never "offline".
nonisolated enum TsPing {
    /// Five replies end an attempt.
    static let maxReplies = 5
    /// One deadline, ten seconds from the start: not from the last reply, and never one per reply.
    static let limit: Duration = .seconds(10)
    /// The one reply a refused ping records, Android's own words (`PingRunner.run`): the engine declining to open is an
    /// error that stands at once, not a deadline — and the board never says offline.
    static let refused = "the ping didn't start"

    /// How a reply travelled, as the engine reports it (Android `pingPath`): direct, through another peer by name, or
    /// through a relay region by its DERP code. Nil when Tailscale said none of the three.
    enum Path: Equatable, Sendable {
        case direct
        case peerRelay(String)
        case region(String)

        init?(isDirect: Bool, peerRelay: String, region: String) {
            let peer = peerRelay.trimmingCharacters(in: .whitespacesAndNewlines)
            let code = region.trimmingCharacters(in: .whitespacesAndNewlines)
            if isDirect { self = .direct }
            else if !peer.isEmpty { self = .peerRelay(peer) }
            else if !code.isEmpty { self = .region(code) }
            else { return nil }
        }
    }

    /// One answer to a ping: how long it took, in whole milliseconds as the engine measured them, and how it travelled
    /// — or the engine's own error instead of an answer, which ends the attempt at once rather than at the deadline.
    enum Reply: Equatable, Sendable {
        case answer(ms: Int, path: Path?)
        case failed(String)
    }

    enum StreamEnd: Equatable, Sendable {
        case failed(String)
        case cancelled
        case lost
    }

    /// Why an attempt no longer runs. A deadline is not a cancel (the device may be asleep or blocking pings, and the
    /// model never says offline), and a close says which one ended it, so a page can tell a closed sheet from a VPN
    /// stop from an engine reload.
    enum Ending: Equatable, Sendable {
        case full // the fifth reply
        case deadline // ten seconds without a fifth reply
        case closed // the ping was stopped or the sheet was closed
        case vpnStopped
        case reloaded // the engine reloaded
        case failed // the engine's own error
    }

    /// One attempt at one device: the number its replies, deadline and close carry (a newer attempt has a higher one),
    /// the address it pings, the five replies kept, the instant it is due, and how it ended once it has.
    struct Attempt: Equatable, Sendable {
        let token: Int
        let peer: String
        let address: String
        let deadline: ContinuousClock.Instant
        private(set) var replies: [Reply] = []
        private(set) var ending: Ending?

        var running: Bool { ending == nil }

        /// `reply` as the next one, ending the attempt at the fifth; true when this one ended it.
        mutating func note(_ reply: Reply) -> Bool {
            guard running else { return false }
            replies.append(reply)
            if replies.count >= TsPing.maxReplies {
                ending = .full
                return true
            }
            return false
        }

        /// Ends it for `ending`, with `reply` as its last one if there is one; false when it had already ended.
        mutating func finish(_ ending: Ending, reply: Reply? = nil) -> Bool {
            guard running else { return false }
            if let reply { replies.append(reply) }
            self.ending = ending
            return true
        }
    }

    /// The attempt running now, at most one. A start replaces the one before it, and a reply, a deadline or an end that
    /// carries another attempt's token changes nothing: an old attempt never writes into a newer one.
    struct Model: Equatable, Sendable {
        private(set) var attempt: Attempt?
        private var issued = 0

        /// Pings `address`, the address `peer` was picked as, from `now`: a fresh token and a deadline `TsPing.limit`
        /// away. The token is what this attempt's replies, deadline and close go by.
        mutating func start(peer: String, address: String, now: ContinuousClock.Instant) -> Int {
            issued += 1
            attempt = Attempt(token: issued, peer: peer, address: address,
                              deadline: now.advanced(by: TsPing.limit))
            return issued
        }

        /// `reply` as attempt `token`'s next one; true when it ended it (the fifth), so its session closes now. False
        /// once a newer attempt runs, or this one ended.
        mutating func note(_ reply: Reply, token: Int) -> Bool {
            guard var attempt, attempt.token == token else { return false }
            let ended = attempt.note(reply)
            self.attempt = attempt
            return ended
        }

        /// Ends attempt `token` on the engine's own error: the error stands as its last reply, shown at once rather
        /// than after ten seconds. False once a newer attempt runs, or this one ended.
        mutating func fail(_ why: String, token: Int) -> Bool {
            guard var attempt, attempt.token == token else { return false }
            let ended = attempt.finish(.failed, reply: .failed(why))
            self.attempt = attempt
            return ended
        }

        /// Ends attempt `token` for `ending`; false once a newer attempt runs, or this one ended.
        mutating func end(_ ending: Ending, token: Int) -> Bool {
            guard var attempt, attempt.token == token else { return false }
            let ended = attempt.finish(ending)
            self.attempt = attempt
            return ended
        }

        /// Ends the attempt running now — the sheet closed, the VPN stopped, the engine reloaded — and returns its
        /// token, so the close reaches its own session and no other. Nil when nothing runs.
        mutating func end(_ ending: Ending) -> Int? {
            guard var attempt, attempt.running else { return nil }
            _ = attempt.finish(ending)
            self.attempt = attempt
            return attempt.token
        }

        /// Attempt `token`'s deadline came, read from the clock. True when that ended it: the replies it had stay, and
        /// it never reads as offline. False once it ended (the fifth reply, a close) or a newer attempt runs.
        mutating func expire(_ token: Int, now: ContinuousClock.Instant) -> Bool {
            guard let attempt, attempt.token == token, now >= attempt.deadline else { return false }
            return end(.deadline, token: token)
        }

        /// Whether `token` is the attempt running now: what a session's open checks before it keeps its handle, and
        /// what makes a late reply of a replaced attempt do nothing.
        func isCurrent(_ token: Int) -> Bool {
            attempt.map { $0.token == token && $0.running } ?? false
        }
    }
}

/// A scheduled deadline: once cancelled it never runs.
@MainActor protocol TsPingTick: AnyObject {
    func cancel()
}

/// The clock an attempt runs on: its start reads the instant the deadline is set from, and its deadline is scheduled
/// here, so the model never reads a clock of its own. The app passes one over `ContinuousClock`; tests pass their own.
/// Its two ways of running work are Android's `PingWorker` — `schedule` and `execute`.
@MainActor protocol TsPingClock {
    var now: ContinuousClock.Instant { get }
    /// Runs `work` once `delay` has passed, on this actor; the tick calls it off.
    func after(_ delay: Duration, _ work: @escaping @MainActor () -> Void) -> any TsPingTick
    /// Runs `work` on this actor's next turn, as Android's `PingWorker.execute` hands work to its ping thread: what a
    /// close asked for from inside the engine's own callback goes through, so it never runs there (see
    /// `TsPingSession`).
    func soon(_ work: @escaping @MainActor () -> Void)
}

@MainActor struct ContinuousTsPingClock: TsPingClock {
    var now: ContinuousClock.Instant { .now }

    func after(_ delay: Duration, _ work: @escaping @MainActor () -> Void) -> any TsPingTick {
        let deadline = now + delay
        return Tick(task: Task {
            do {
                try await ContinuousClock().sleep(until: deadline)
            } catch {
                return
            }
            guard !Task.isCancelled else { return }
            work()
        })
    }

    func soon(_ work: @escaping @MainActor () -> Void) {
        Task { work() }
    }

    private final class Tick: TsPingTick {
        let task: Task<Void, Never>

        init(task: Task<Void, Never>) { self.task = task }
        func cancel() { task.cancel() }
    }
}

/// The engine's ping session: `close` ends its receive loop, so it is never called from one of its own callbacks.
/// `TsPing.Pinger` keeps that: a reply or an engine error is recorded as it arrives and the close it asks for goes to
/// `TsPingClock.soon`, the next turn, exactly as Android hands it to its worker.
@MainActor protocol TsPingSession: AnyObject {
    func close()
}

/// Opens one session to one address. Throwing is the transport refusing the
/// ping, which is an error, not a deadline. `reply` and `end` are called on the main actor; hopping the engine's own
/// thread onto it is D-5's wiring.
@MainActor protocol TsPingTransport {
    /// `end` reports why the stream ended so the pinger can finish the attempt.
    func open(_ address: String, reply: @escaping @MainActor (TsPing.Reply) -> Void,
              end: @escaping @MainActor (TsPing.StreamEnd) -> Void) throws -> any TsPingSession
}

extension TsPing {
    /// The one attempt at a time and the session behind it: a start closes the session it replaces before it opens its
    /// own, and the close of a replaced attempt leaves the new one alone. Android's `PingRunner` without its worker:
    /// the main actor is the order, so no open, close or deadline runs beside another, and nothing runs on the engine's
    /// thread.
    ///
    /// The session contract holds here: a reply or an engine error arrives inside the session's own callback, so it is
    /// recorded at once and the close it asks for is handed to `clock.soon` — the next turn — never run inline, because
    /// `TsPingSession.close` ends the receive loop that callback came from. The token makes the hand-over safe: a close
    /// that arrives after a newer attempt started finds a different session and closes nothing.
    @MainActor final class Pinger {
        private let transport: any TsPingTransport
        private let clock: any TsPingClock
        private let isConnected: () -> Bool
        private var session: (token: Int, session: any TsPingSession)?
        private var due: (any TsPingTick)?

        /// What a page shows: the attempt running now, or the one that ended last. Nil before the first ping.
        private(set) var model = Model()

        var attempt: Attempt? { model.attempt }

        init(transport: any TsPingTransport, clock: any TsPingClock, isConnected: @escaping () -> Bool = { true }) {
            self.transport = transport
            self.clock = clock
            self.isConnected = isConnected
        }

        isolated deinit { closeHeld() }

        /// Pings `address`, the address `peer` was picked as. The attempt before it ends, and its session closes before
        /// this one opens: one ping at a time.
        func ping(peer: String, address: String) {
            let token = model.start(peer: peer, address: address, now: clock.now)
            closeHeld()
            guard model.isCurrent(token) else { return } // a newer ping or a close took over: nothing to open
            do {
                let opened = try transport.open(address,
                                                reply: { [weak self] in self?.arrive($0, token: token) },
                                                end: { [weak self] in self?.finish($0, token: token) })
                // The attempt ended while it opened (a close): nothing else would close this one.
                guard model.isCurrent(token) else {
                    opened.close()
                    return
                }
                session = (token, opened)
                // Schedule the timer for what's left of the ten seconds from the start, including time spent opening.
                due = clock.after(remaining(token)) { [weak self] in self?.expire(token) }
            } catch {
                finish(.failed(TsPing.refused), token: token)
            }
        }

        /// Ends the running attempt (a sheet closed, the VPN stopped, the engine reloaded): its replies stop landing
        /// and its session closes. A close is a cancel, and stays told apart from a deadline.
        func stop(_ ending: Ending = .closed) {
            guard let token = model.end(ending) else { return }
            close(token)
        }

        /// Check the deadline before counting a reply because the timer callback can be delayed.
        /// The session's own callback must defer closing, even when the deadline has passed.
        private func arrive(_ reply: Reply, token: Int) {
            if model.expire(token, now: clock.now) || model.note(reply, token: token) {
                closeNextTurn(token)
            }
        }

        /// A terminal stream event ends the current attempt immediately and defers the close.
        private func finish(_ event: StreamEnd, token: Int) {
            guard let attempt, attempt.token == token, attempt.running else { return }
            let ended: Bool
            if !isConnected() {
                ended = model.end(.vpnStopped, token: token)
            } else {
                switch event {
                case .cancelled:
                    ended = model.end(.closed, token: token)
                case .lost:
                    ended = attempt.replies.isEmpty
                        ? model.fail(TsPing.refused, token: token)
                        : model.end(.closed, token: token)
                case .failed(let why):
                    ended = model.fail(why, token: token)
                }
            }
            if ended, session?.token == token { closeNextTurn(token) }
        }

        /// Attempt `token`'s deadline came, as the clock counts it.
        private func expire(_ token: Int) {
            if model.expire(token, now: clock.now) { close(token) }
        }

        /// Hands attempt `token`'s close to the clock's next turn, as Android hands it to its worker: `close` waits for
        /// the session's receive loop, and the callback that asked for it runs on that loop.
        private func closeNextTurn(_ token: Int) {
            clock.soon { [weak self] in self?.close(token) }
        }

        /// How much of attempt `token`'s deadline is left, as the start set it: a slow open takes from the ten seconds
        /// rather than pushing them out, and an open that already outlasted them leaves nothing to wait.
        private func remaining(_ token: Int) -> Duration {
            guard let attempt = model.attempt, attempt.token == token else { return .zero }
            let left = attempt.deadline - clock.now
            return left > .zero ? left : .zero
        }

        /// Closes the session of attempt `token`, and only that one: a replaced attempt's close reaches no other
        /// session, and never calls off the deadline of the attempt running now. Never called from a session's own
        /// callback: `arrive` and `finish` hand it to `closeNextTurn`.
        private func close(_ token: Int) {
            guard let session, session.token == token else { return }
            self.session = nil
            due?.cancel()
            due = nil
            session.session.close() // a close that fails changes nothing a page shows
        }

        /// Closes whatever session is held, for the start that replaces it.
        private func closeHeld() {
            let held = session
            session = nil
            due?.cancel()
            due = nil
            held?.session.close()
        }
    }
}

/// One sheet's selected peer, carried unchanged to the extension over a dedicated XPC connection.
@MainActor final class XPCPingTransport: TsPingTransport {
    typealias Connect = (TsPingTarget, @escaping @MainActor @Sendable (TsPingWire) -> Void,
                         @escaping @MainActor @Sendable () -> Void) -> () -> Void

    private let target: TsPingTarget
    private let connected: () -> Bool
    private let connect: Connect

    init(target: TsPingTarget, connected: @escaping () -> Bool, connect: @escaping Connect) {
        self.target = target
        self.connected = connected
        self.connect = connect
    }

    #if !UNBRAID_TESTS
    convenience init(target: TsPingTarget, connected: @escaping () -> Bool) {
        self.init(target: target, connected: connected) { target, event, lost in
            let relay = PingEvents(event)
            let stream = EngineLink.subscribe(relay, lost: { DispatchQueue.main.async(execute: lost) }) { proxy, accepted in
                proxy.startTailscalePing(target.peer, address: target.address, reply: accepted)
            }
            return { stream.close() }
        }
    }
    #endif

    func open(_ address: String, reply: @escaping @MainActor (TsPing.Reply) -> Void,
              end: @escaping @MainActor (TsPing.StreamEnd) -> Void) throws -> any TsPingSession {
        guard connected(), address == target.address, !target.peer.isEmpty else { throw Refused() }
        let session = Session()
        session.disconnect = connect(target, { [weak session] value in
            guard let session, !session.ended else { return }
            switch value {
            case let .reply(ms, direct, peerRelay, region):
                reply(.answer(ms: ms, path: .init(isDirect: direct, peerRelay: peerRelay, region: region)))
            case .timeout:
                // The attempt's own clock applies its deadline, keeping its replies and timeout state.
                session.ended = true
            case .failed:
                session.ended = true
                end(.failed(TsPing.refused))
            case .cancelled:
                session.ended = true
                end(.cancelled)
            }
        }, { [weak session] in
            guard let session, !session.ended else { return }
            session.ended = true
            end(.lost)
        })
        return session
    }

    private struct Refused: Error {}

    private final class Session: TsPingSession {
        var ended = false
        var disconnect: (() -> Void)?

        func close() {
            ended = true
            let close = disconnect
            disconnect = nil
            close?()
        }
    }
}

#if !UNBRAID_TESTS
private nonisolated final class PingEvents: NSObject, EngineEventsProtocol, Sendable {
    private let event: @MainActor @Sendable (TsPingWire) -> Void
    init(_ event: @escaping @MainActor @Sendable (TsPingWire) -> Void) { self.event = event }

    func tailscalePing(_ data: Data) {
        guard let value = try? JSONDecoder().decode(TsPingWire.self, from: data) else { return }
        DispatchQueue.main.async { self.event(value) }
    }

    func connectionEvents(_ data: Data) {}
    func status() {}
    func logs(_ lines: [String]) {}
    func tailscale(_ data: Data) {}
    func lost() {}
}
#endif
