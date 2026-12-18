import Foundation

/// Shared by the attended retry episodes of one session. Only verified observations go here.
@MainActor
final class TrialLedger {
    nonisolated struct Request {
        let peer: WgPeer
        // Already eligible for every member of the confirmed group, in picker order.
        let candidates: [Mullvad.SsIngress]
        let before: InstallStamp
    }

    nonisolated struct Reservation: Equatable, Sendable {
        fileprivate let id: UUID
        fileprivate let peer: WgPeer
        fileprivate let current: Mullvad.SsIngress
        fileprivate let before: InstallStamp
        let candidate: Mullvad.SsIngress
    }

    private struct Budget {
        var spent = 0
        var tried: Set<Mullvad.SsIngress> = []
        var lastInstall: UUID?
    }

    private var path: UUID?
    private var active: Set<WgPeer> = []
    private var budgets: [WgPeer: Budget] = [:]
    private var pending: [WgPeer: UUID] = [:]

    /// An uncertain path suspends new work and invalidates pending installs. Only a proven
    /// path change clears the budget. The active set must come from the same observation.
    func observe(path observed: UUID?, activePeers: [WgPeer]) {
        guard let observed else {
            active.removeAll()
            pending.removeAll()
            return
        }
        if observed != path {
            path = observed
            budgets.removeAll()
            pending.removeAll()
        }
        active = Set(activePeers.map(Self.identity))
        budgets = budgets.filter { active.contains($0.key) }
        pending = pending.filter { active.contains($0.key) }
    }

    func reserve(_ request: Request) -> Reservation? {
        let peer = Self.identity(request.peer)
        let budget = budgets[peer, default: Budget()]
        guard active.contains(peer), pending[peer] == nil, budget.spent < 3,
              request.before.starts < UInt64.max, let hop = request.peer.ss else { return nil }
        let current = Mullvad.SsIngress(ip: hop.server, port: hop.port)
        guard let candidate = request.candidates.first(where: { $0 != current && !budget.tried.contains($0) })
        else { return nil }

        let id = UUID()
        pending[peer] = id
        return Reservation(id: id, peer: peer, current: current, before: request.before, candidate: candidate)
    }

    /// Consumes the reservation even when the start cannot be credited. The trial supplies
    /// a stamp only when at least one member exactly matches the expected unblocked install.
    func finish(_ reservation: Reservation, stamp: InstallStamp?) -> Bool {
        let peer = reservation.peer
        guard pending[peer] == reservation.id else { return false }
        pending.removeValue(forKey: peer)
        guard let stamp, stamp.processSession == reservation.before.processSession,
              stamp.starts == reservation.before.starts + 1 else { return false }
        budgets[peer, default: Budget()].spent += 1
        budgets[peer, default: Budget()].tried.formUnion([reservation.current, reservation.candidate])
        budgets[peer, default: Budget()].lastInstall = reservation.id
        return true
    }

    /// Reset only the winning promotion's budget. Keep its failed previous hop out of the next retry.
    func promoted(_ reservation: Reservation) {
        let peer = reservation.peer
        guard budgets[peer]?.lastInstall == reservation.id, pending[peer] == nil else { return }
        budgets[peer] = Budget(tried: [reservation.current])
    }

    private static func identity(_ peer: WgPeer) -> WgPeer {
        var peer = peer
        peer.ss = nil
        return peer
    }
}
