import Foundation

/// Retry dates belong to the inputs that produced a blocked route, not to an engine start.
nonisolated struct RouteRetry<Key: Equatable> {
    private struct Entry {
        var key: Key
        var attempts: Int
        var next: Date
    }
    private var entries: [String: Entry] = [:]
    private let delays: [TimeInterval] = [5, 15, 30, 60, 300]
    /// On a network just joined the waits stop at a minute: behind a hotel's sign-in page nothing answers until the user
    /// has signed in, in a browser too, and macOS doesn't always say when.
    private let settling: TimeInterval = 15 * 60, settlingWait: TimeInterval = 60
    private var joined: Date?

    mutating func networkChanged(now: Date) { joined = now }

    private func wait(_ attempts: Int, now: Date) -> TimeInterval {
        let delay = delays[min(attempts, delays.count - 1)]
        guard let joined, now >= joined, now < joined.addingTimeInterval(settling) else { return delay }
        return min(delay, settlingWait)
    }

    mutating func update(_ blocked: [String: LinkPicker.Blocked], setup: Setup, removedPins: LinkPicker.RemovedPins,
                         revision: Key, attempted: Set<String>, now: Date) {
        let eligible = blocked.filter { id, reason in
            guard let route = setup.route(id), removedPins.reason(for: route) == nil,
                  removedPins.nativeEntryReason(for: route, in: setup) == nil else { return false }
            switch reason { case .signedOut, .refused, .removed, .keyLeftOut, .otherExit: return false; default: return true }
        }.mapValues { _ in revision }
        update(eligible, attempted: attempted, now: now)
    }

    mutating func update(_ blocked: [String: Key], attempted: Set<String>, now: Date) {
        entries = entries.filter { blocked[$0.key] == $0.value.key }
        for (id, key) in blocked {
            if entries[id] == nil { entries[id] = Entry(key: key, attempts: 0, next: now.addingTimeInterval(delays[0])); continue }
            guard attempted.contains(id), var entry = entries[id] else { continue }
            entry.attempts += 1
            entry.next = now.addingTimeInterval(wait(entry.attempts, now: now))
            entries[id] = entry
        }
    }

    mutating func forgetRemovedNativeEntries(in setup: Setup, removedPins: LinkPicker.RemovedPins) -> Bool {
        let count = entries.count
        entries = entries.filter { id, _ in
            setup.route(id).map { removedPins.nativeEntryReason(for: $0, in: setup) == nil } ?? true
        }
        return count != entries.count
    }

    /// A failed retry keeps the inputs it was scheduled for, even while another setup is pending.
    mutating func failed(attempted: Set<String>, now: Date) {
        update(entries.mapValues(\.key), attempted: attempted, now: now)
    }

    var dates: [String: Date] { entries.mapValues(\.next) }
    func due(now: Date) -> Set<String> { Set(entries.filter { $0.value.next <= now }.map(\.key)) }
    mutating func clear() { entries.removeAll() }
}

/// Suppresses the initial observation and coalesces a burst to its final identity. A return to the identity last
/// delivered is no change, unless the network was down in between: another Wi-Fi on the same interface with a router
/// at the same address looks the same once joined, and is still a move that may fix blocked routes.
nonisolated struct NetworkChanges<Identity: Equatable> {
    private var delivered: Identity?
    private var deliveredDown = false
    private var pending: Identity?
    private var pendingDown = false
    private var wentDown = false
    private(set) var deadline: Date?

    /// `down`: no network at all in this observation (no Wi-Fi or Ethernet), so what comes after it is another joining.
    /// A drop seen while the last delivered state was down already is nothing new.
    mutating func observe(_ identity: Identity, down: Bool = false, now: Date) {
        guard let delivered else { self.delivered = identity; deliveredDown = down; return }
        if down && !deliveredDown { wentDown = true }
        if identity == delivered && !wentDown { pending = nil; deadline = nil; return }
        guard pending != identity else { return }
        pending = identity
        pendingDown = down
        deadline = now.addingTimeInterval(2)
    }

    mutating func take(now: Date) -> Bool {
        guard let deadline, deadline <= now, let pending else { return false }
        delivered = pending
        deliveredDown = pendingDown
        self.pending = nil
        self.deadline = nil
        wentDown = false
        return true
    }
}

/// A retry budget for one committed, exact tunnel identity. All inputs are observations from its caller.
nonisolated struct MullvadRecovery {
    typealias Ingress = Mullvad.SsIngress
    typealias Instant = ContinuousClock.Instant

    struct Lifetime: Equatable, Sendable {
        let connection: UUID
        let network: UUID
        let account: UUID
        let device: UUID
    }

    struct Relay: Equatable, Sendable {
        let host: String
        let ip: String
        let publicKey: String
    }

    /// A caller-owned transient history. Connection identity deliberately does not follow a failed hop.
    struct FailureHistory: Sendable {
        struct Key: Equatable, Sendable {
            let network: UUID
            let account: UUID
            let device: UUID
            let relay: Relay
            let hop: Ingress
        }

        private struct Entry: Sendable {
            let key: Key
            let at: Instant

            func valid(at now: Instant) -> Bool { at <= now && at.duration(to: now) < .seconds(600) }
        }

        private var entries: [Entry] = []

        func contains(_ key: Key, now: Instant) -> Bool {
            entries.contains { $0.key == key && $0.valid(at: now) }
        }

        mutating func noteFailure(_ key: Key, now: Instant) {
            entries.removeAll { $0.key == key || !$0.valid(at: now) }
            if entries.count == 64 { entries.removeFirst() }
            entries.append(Entry(key: key, at: now))
        }

        mutating func clear(_ key: Key) { entries.removeAll { $0.key == key } }
    }

    struct Scope: Equatable, Sendable {
        let lifetime: Lifetime
        let profile: UUID
        let setup: UUID
    }

    struct Member: Equatable, Sendable {
        let id: String
        let tunnel: String
        let current: Ingress
        let pinned: Bool
        let eligible: Bool
        // Empty means a verified shared member adds no candidate constraints. Ineligible members always veto.
        let candidates: [Ingress]
    }

    struct Group: Equatable, Sendable {
        let scope: Scope
        let revision: UUID
        let members: [Member]

        var ids: Set<String> { Set(members.map(\.id)) }
    }

    struct Health: Equatable, Sendable {
        let scope: Scope
        let revision: UUID
        let hop: Ingress
        let began: Instant
        let ended: Instant
        let answered: [String: Bool]

        func fresh(now: Instant, maxAge: Duration) -> Bool {
            began <= ended && ended <= now && ended.duration(to: now) <= maxAge
        }
    }

    struct Trial: Equatable, Sendable {
        let id: UUID
        let scope: Scope
        let routes: Set<String>
        let from: Ingress
        let to: Ingress
        fileprivate let sourceRevision: UUID
        fileprivate let proposed: Instant
    }

    enum Result: Equatable, Sendable { case ignored, deferred, spent, confirmed }
    enum Outcome: Equatable, Sendable {
        case interrupted
        case failed
        case checked(Health)
    }

    private struct Installed {
        let revision: UUID
        let at: Instant
    }

    private struct Confirmation {
        let trial: Trial
        let revision: UUID

        func accepts(_ group: Group) -> Bool {
            guard group.scope.lifetime == trial.scope.lifetime else { return true }
            guard group.revision != trial.sourceRevision else { return false }
            return group.scope != trial.scope || (group.revision == revision && group.members.first?.current == trial.to)
        }
    }

    private let tunnel: String
    private let relay: Relay
    private var lifetime: Lifetime?
    private var group: Group?
    private var lastFailure: Instant?
    private var attempts = 0
    private var tried: Set<Ingress> = []
    private var pending: Trial?
    private var installed: Installed?
    private var unconfirmedRevision: UUID?
    private var confirmation: Confirmation?

    init(tunnel: String, relay: Relay) {
        self.tunnel = tunnel
        self.relay = relay
    }

    /// Supply only the latest authoritative committed snapshot. The caller must fence stale snapshots before this call.
    /// Missing or changed groups cancel pending work without clearing the same-network budget.
    mutating func updateCommitted(_ observed: Group?) {
        let next = observed.flatMap { value in
            value.revision != unconfirmedRevision && valid(value)
                && (confirmation?.accepts(value) ?? true) ? value : nil
        }
        guard next != group else { return }
        group = next
        pending = nil
        installed = nil
        if let scope = next?.scope {
            if scope.lifetime != lifetime {
                lifetime = scope.lifetime
                lastFailure = nil
                attempts = 0
                tried = []
            }
            confirmation = nil
        }
    }

    /// Use one monotonic clock. The caller must settle or interrupt every accepted trial within a bounded interval.
    mutating func propose(failed health: Health, now: Instant, maxAge: Duration, id: UUID,
                          history: FailureHistory) -> Trial? {
        guard pending == nil, attempts < 3, let group, let current = group.members.first?.current,
              health.scope == group.scope, health.revision == group.revision, health.hop == current,
              Set(health.answered.keys) == group.ids, health.answered.values.allSatisfy({ !$0 }),
              health.fresh(now: now, maxAge: maxAge), lastFailure.map({ health.began >= $0 && health.ended > $0 }) ?? true,
              let source = group.members.first(where: { $0.pinned && !$0.candidates.isEmpty }),
              let next = source.candidates.first(where: { candidate in
                  candidate != current && !tried.contains(candidate)
                    && !history.contains(historyKey(group.scope.lifetime, hop: candidate), now: now)
                    && group.members.allSatisfy { $0.candidates.isEmpty || $0.candidates.contains(candidate) }
              }) else { return nil }

        lastFailure = health.ended
        let trial = Trial(id: id, scope: group.scope, routes: group.ids, from: current, to: next,
                          sourceRevision: group.revision, proposed: now)
        pending = trial
        return trial
    }

    /// Record the independently observed installation here only. Until exact confirmation, it is not committed evidence.
    mutating func didInstall(_ trial: Trial, revision: UUID, at: Instant) -> Bool {
        guard pending == trial, installed == nil, revision != trial.sourceRevision, at >= trial.proposed else { return false }
        installed = Installed(revision: revision, at: at)
        unconfirmedRevision = revision
        return true
    }

    mutating func finish(_ trial: Trial, outcome: Outcome, now: Instant, maxAge: Duration,
                         history: inout FailureHistory) -> Result {
        guard pending == trial, now >= trial.proposed else { return .ignored }
        let result: Result
        switch outcome {
        case .interrupted:
            result = .deferred
        case .failed:
            guard let installed, now >= installed.at else { return .ignored }
            result = .spent
        case .checked(let health):
            guard let installed, health.scope == trial.scope, health.revision == installed.revision,
                  health.hop == trial.to, health.began > installed.at, health.fresh(now: now, maxAge: maxAge),
                  Set(health.answered.keys) == trial.routes, health.answered.values.allSatisfy({ $0 }) else { return .ignored }
            confirmation = Confirmation(trial: trial, revision: installed.revision)
            unconfirmedRevision = nil
            group = nil
            attempts = 0
            tried = []
            result = .confirmed
        }

        pending = nil
        installed = nil
        lastFailure = now
        if result == .spent {
            attempts += 1
            tried.formUnion([trial.from, trial.to])
        }
        let key = historyKey(trial.scope.lifetime, hop: trial.to)
        switch result {
        case .spent: history.noteFailure(key, now: now)
        case .confirmed: history.clear(key)
        case .ignored, .deferred: break
        }
        return result
    }

    private func historyKey(_ lifetime: Lifetime, hop: Ingress) -> FailureHistory.Key {
        .init(network: lifetime.network, account: lifetime.account, device: lifetime.device, relay: relay, hop: hop)
    }

    private func validIngress(_ ingress: Ingress) -> Bool {
        (1...65535).contains(ingress.port) && Mullvad.ssAddress(ingress.ip)
    }

    private func valid(_ group: Group) -> Bool {
        guard let current = group.members.first?.current, group.ids.count == group.members.count,
              group.members.contains(where: { $0.pinned && !$0.candidates.isEmpty }) else { return false }
        return group.members.allSatisfy { member in
            member.eligible && !member.id.isEmpty && member.tunnel == tunnel && member.current == current
                && member.candidates.count <= 8 && Set(member.candidates).count == member.candidates.count
                && validIngress(member.current) && member.candidates.allSatisfy(validIngress)
        }
    }
}
