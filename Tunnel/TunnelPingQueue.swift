import Foundation
import Synchronization

/// Serializes native opens, closes and replies across all connections. Closing a Go session can wait for its callback,
/// so native callbacks only enqueue work. A late reply or stop can only affect the session it came from.
nonisolated final class TunnelPingQueue: Sendable {
    typealias Event = @Sendable (TsPingWire) -> Void
    typealias Close = @Sendable () -> Void
    typealias Check = @Sendable () -> Bool
    typealias Open = @Sendable (TsPingTarget, Check, @escaping Event) -> Close?

    private let work = DispatchQueue(label: "app.unbraid.tailscale.ping", qos: .utility)
    private let now: @Sendable () -> DispatchTime
    private let schedule: @Sendable (DispatchTime, @escaping Close) -> Close

    private struct Key: Sendable {
        let connection: UUID
        let attempt = UUID()
        let engine: Int
    }

    private struct Start: Sendable {
        let deadline: DispatchTime
        let target: TsPingTarget
        let isCurrent: Check
        let open: Open
        let event: Event
        let accepted: @Sendable (Bool) -> Void
    }

    private struct Slot {
        let key: Key
        var pending: Start?
    }

    private struct Inbox {
        var slots: [UUID: Slot] = [:]
        var scheduled: Set<UUID> = []
    }

    private struct Attempt {
        let key: Key
        let deadline: DispatchTime
        let close: Close
        let cancelTimer: Close
        let event: Event
        let isCurrent: Check
        var replies = 0
    }

    // Starts and stops update the inbox even while the worker is waiting for engine access.
    private let inbox = Mutex(Inbox())
    nonisolated(unsafe) private var active: Attempt? // work only

    init(now: @escaping @Sendable () -> DispatchTime = { .now() },
         schedule: @escaping @Sendable (DispatchTime, @escaping Close) -> Close = { deadline, fire in
             let timer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
             timer.schedule(deadline: deadline)
             timer.setEventHandler(handler: fire)
             timer.activate()
             return { timer.cancel() }
         }) {
        self.now = now
        self.schedule = schedule
    }

    func start(_ id: UUID, engine: Int, target: TsPingTarget, isCurrent: @escaping Check,
               open: @escaping Open, event: @escaping Event, accepted: @escaping @Sendable (Bool) -> Void) {
        let key = Key(connection: id, engine: engine)
        let request = Start(deadline: now() + .seconds(10), target: target, isCurrent: isCurrent,
                            open: open, event: event, accepted: accepted)
        let previous = inbox.withLock { state in
            let previous = state.slots.updateValue(Slot(key: key, pending: request), forKey: id)
            // While the worker is busy, replace the payload on this connection's one scheduled turn.
            if state.scheduled.insert(id).inserted { work.async { self.runPending(id) } }
            return previous?.pending
        }
        previous?.accepted(false)
    }

    func stop(_ id: UUID) { cancel { _ in [id] } }

    func stop(engine: Int) {
        cancel { slots in slots.values.filter { $0.key.engine == engine }.map { $0.key.connection } }
    }

    private func cancel(_ matching: ([UUID: Slot]) -> [UUID]) {
        let removed = inbox.withLock { state in
            let removed = matching(state.slots).compactMap { state.slots.removeValue(forKey: $0) }
            if !removed.isEmpty { work.async { self.finishSuperseded() } }
            return removed
        }
        for slot in removed { slot.pending?.accepted(false) }
    }

    #if UNBRAID_TESTS
    func drain() { work.sync {} }
    #endif

    private func runPending(_ id: UUID) {
        let slot = inbox.withLock { state in
            state.scheduled.remove(id)
            let slot = state.slots[id]
            state.slots[id]?.pending = nil
            return slot
        }
        finishSuperseded()
        guard let slot, let request = slot.pending else { return }
        let key = slot.key
        let isCurrent: Check = { self.isLatest(key) && request.isCurrent() }
        let mayOpen: Check = { isCurrent() && self.now() < request.deadline }
        var started = false
        defer {
            if !started { retire(key) }
            request.accepted(started)
        }
        guard mayOpen() else { return }
        finish(.cancelled)
        guard mayOpen(), let close = request.open(request.target, mayOpen, { [weak self] value in
            self?.receive(value, from: key)
        }) else { return }
        guard mayOpen() else { close(); return }
        let cancelTimer = schedule(request.deadline) { [weak self] in self?.receive(.timeout, from: key) }
        active = Attempt(key: key, deadline: request.deadline, close: close, cancelTimer: cancelTimer,
                         event: request.event, isCurrent: request.isCurrent)
        started = true
    }

    private func isLatest(_ key: Key) -> Bool {
        inbox.withLock { $0.slots[key.connection]?.key.attempt == key.attempt }
    }

    private func retire(_ key: Key) {
        inbox.withLock {
            if $0.slots[key.connection]?.key.attempt == key.attempt {
                $0.slots.removeValue(forKey: key.connection)
            }
        }
    }

    private func finishSuperseded() {
        if let attempt = active, !isLatest(attempt.key) { finish(.cancelled) }
    }

    private func receive(_ value: TsPingWire, from key: Key) {
        work.async {
            guard let attempt = self.active, attempt.key.attempt == key.attempt else { return }
            guard self.isLatest(key), attempt.isCurrent() else { return self.finish(.cancelled) }
            guard self.now() < attempt.deadline else { return self.finish(.timeout) }
            if case .reply = value {
                attempt.event(value)
                self.active?.replies += 1
                if self.active?.replies == 5 { self.finish(nil) }
            } else {
                self.finish(value)
            }
        }
    }

    private func finish(_ ending: TsPingWire?) {
        guard let attempt = active else { return }
        active = nil
        retire(attempt.key)
        attempt.cancelTimer()
        attempt.close()
        if let ending { attempt.event(ending) }
    }
}
