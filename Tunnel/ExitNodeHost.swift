import Foundation
@preconcurrency import Libbox
import Synchronization

/// "Offer this Mac as an exit node" in the extension: each user's saved choice beside their Tailscale state, and the
/// engine's process-wide sharing gate. The rules are `Taildrop`'s, under this feature's own record name; only what
/// differs from files is here.
enum ExitNodeHost {
    static let choices = Taildrop.Choices(read: { try PacketTunnelProvider.vault.open($0) },
                                           write: { PacketTunnelProvider.vault.write($0, $1) },
                                           name: { "exitnode-\($0)" })
    private static let gate = Taildrop.Gate { LibboxSetTailnetForwardAllowed($0) }
    /// The count of the engine that was started with a configuration that offers this Mac; nil for none.
    private static let compiled = Mutex<Int?>(nil)

    /// Every start, reload and stop of the engine, and an Off: the gate shuts. Never blocks.
    static func close() { gate.close() }

    /// The engine counted [engine] now runs [run].
    static func started(_ engine: Int, run: String) {
        compiled.withLock { $0 = ConfigVet.advertisesExitNode(run) ? engine : nil }
    }

    /// Opens the gate if everything fits now (`Taildrop.mayOpen`). On the provider's engine queue only.
    static func arm(owner: uid_t?, engine: Int?) {
        let ticket = gate.ticket()
        let choice = owner.map { choices.state($0) } ?? .off
        guard Taildrop.mayOpen(owner: owner, engine: engine, compiled: compiled.withLock({ $0 }), choice: choice) else { return }
        gate.open(ticket)
    }

    /// On, decided [at]: never after a later Off.
    static func turnOn(_ uid: uid_t, at: UInt64) -> Bool {
        guard choices.turnOn(uid, at: at) else { return false }
        PacketTunnelProvider.armExitNode()
        return true
    }

    /// Off, a sign-out, a reset or another node: the choice reads off at once and the gate closes (unless another
    /// user's engine runs, whose gate isn't this one's to close). False: the choice couldn't be taken off disk.
    @discardableResult
    static func turnOff(_ uid: uid_t, at: UInt64 = DispatchTime.now().uptimeNanoseconds) -> Bool {
        guard let gone = choices.off(uid, at: at, close: { shut(uid) }, delete: {}) else {
            PacketTunnelProvider.armExitNode()
            return true
        }
        return gone
    }

    /// Shut for [uid]: not another user's running engine.
    private static func shut(_ uid: uid_t) {
        if let owner = PacketTunnelProvider.owner, owner != uid {} else { close() }
    }

    /// The engine reports the node with the sealed identity [identity]: a choice made for another node goes.
    static func noting(_ uid: uid_t, identity: String) {
        if !choices.noting(uid, identity: identity) { turnOff(uid) }
    }
}
