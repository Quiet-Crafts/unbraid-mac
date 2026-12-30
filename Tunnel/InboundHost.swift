import Foundation
@preconcurrency import Libbox
import Synchronization

/// "Let devices reach this Mac" in the extension: the saved choice beside each user's Tailscale state, the one opening
/// there may be, and the engine's question who may be reached. Closing is always allowed, from any thread; only
/// `PacketTunnelProvider.openInbound` opens.
enum InboundHost {
    /// The record file and what overrides it: a later Off, and an Off whose file couldn't be removed.
    private struct Saved {
        var order = Inbound.Order()
        var unremoved: Set<uid_t> = []
    }
    private static let saved = Mutex(Saved())

    /// The node the engine counted `engine` reports for `uid` (from the app's status stream).
    struct Node: Sendable {
        var uid: uid_t
        var engine: Int
        var stableID: String
        var userID: Int64
        var addresses: [String]
        var ipv4: String? { addresses.first(where: Inbound.isTailnetAddress) }
    }
    private static let node = Mutex<Node?>(nil)

    /// The opening in force, and who may be reached.
    private static let opening = Mutex<(held: Inbound.Held, rules: Inbound.Rules)?>(nil)

    private static func name(_ uid: uid_t) -> String { "inbound-\(uid)" }

    private static func stored(_ uid: uid_t, _ s: Saved) -> Inbound.Record? {
        guard !s.unremoved.contains(uid), let data = try? PacketTunnelProvider.vault.open(name(uid)) else { return nil }
        return try? JSONDecoder().decode(Inbound.Record.self, from: data)
    }

    private static func store(_ uid: uid_t, _ record: Inbound.Record) -> Bool {
        guard let data = try? JSONEncoder().encode(record) else { return false }
        return PacketTunnelProvider.vault.write(name(uid), data)
    }

    /// The saved choice of [uid]; nil while off.
    static func record(_ uid: uid_t) -> Inbound.Record? { saved.withLock { stored(uid, $0) } }

    /// On, decided at [at]: never after a later Off.
    static func turnOn(_ uid: uid_t, at: UInt64) -> Bool {
        saved.withLock { s in
            guard s.order.allows(uid, at: at) else { return false }
            let record = stored(uid, s) ?? Inbound.Record()
            guard store(uid, record) else { return false }
            s.order.on(uid, at: at)
            s.unremoved.remove(uid)
            return true
        }
    }

    /// Off: nothing opens from here on, the way in is shut before this returns (unless another user's engine runs, whose
    /// way in isn't this one's to shut), then the record goes. False: it couldn't be removed and may be read again
    /// after a restart.
    static func turnOff(_ uid: uid_t, at: UInt64) -> Bool {
        let latest = saved.withLock { s in
            s.order.off(uid, at: at)
            guard s.order.stands(uid, off: at) else { return false }
            s.unremoved.insert(uid)
            return true
        }
        // Older than an On already accepted: it changes nothing.
        guard latest else { return true }
        if let owner = PacketTunnelProvider.owner, owner != uid {} else { close() }
        // An On accepted meanwhile is the latest word: its record stays.
        return saved.withLock { s in !s.order.stands(uid, off: at) || erase(uid, &s) }
    }

    /// The record goes with what it was made for: a sign-out, a reset, another node.
    @discardableResult
    static func remove(_ uid: uid_t) -> Bool { saved.withLock { erase(uid, &$0) } }

    private static func erase(_ uid: uid_t, _ s: inout Saved) -> Bool {
        guard PacketTunnelProvider.vault.write(name(uid), nil) else { s.unremoved.insert(uid); return false }
        s.unremoved.remove(uid)
        return true
    }

    /// [uid]'s identity is being removed: the record goes, and with it an opening of theirs, not another user's.
    static func drop(_ uid: uid_t) {
        remove(uid)
        if opening.withLock({ $0?.held.what.owner == uid }) { close() }
    }

    /// The engine reports [node] with the sealed identity [identity]: a saved choice learns them, and one made for
    /// another node goes.
    static func noting(_ report: Node, identity: String) {
        saved.withLock { s in
            guard let record = stored(report.uid, s) else { return }
            guard let next = record.noting(node: identity, address: report.ipv4) else {
                if !PacketTunnelProvider.vault.write(name(report.uid), nil) { s.unremoved.insert(report.uid) }
                return
            }
            if next != record { _ = store(report.uid, next) }
        }
    }

    static func report(_ new: Node?) { node.withLock { $0 = new } }
    static func node(_ uid: uid_t, engine: Int) -> Node? { node.withLock { $0?.uid == uid && $0?.engine == engine ? $0 : nil } }
    static func opens(_ uid: uid_t, at: UInt64) -> Bool { saved.withLock { $0.order.opens(uid, at: at) } }

    /// Shut now, in every engine; every arm number taken before this is worthless.
    static func close() {
        LibboxCloseTailnetInbound()
        opening.withLock { $0 = nil }
    }

    /// The app's connection with [hold] ended: what it held closes, nothing newer (`Inbound.Held`). True: only later,
    /// `lastCall` decides then.
    static func sessionEnded(_ hold: Inbound.Held.Hold) -> Bool {
        let end = opening.withLock { $0?.held.ended(hold) }
        if end == .close { close() }
        return end == .closeLater
    }

    /// Nobody came back for what [hold] left open: it closes.
    static func lastCall(_ hold: Inbound.Held.Hold) {
        if opening.withLock({ $0?.held.ended(hold) }) == .closeLater { close() }
    }

    static func quits(_ hold: Inbound.Held.Hold) { opening.withLock { $0?.held.quits(hold) } }
    static func takeOver(_ what: Inbound.Held.What) -> Inbound.Held.Hold? { opening.withLock { $0?.held.takeOver(what) } }

    static func willOpen(_ arm: Int64, _ what: Inbound.Held.What, rules: Inbound.Rules) -> Inbound.Held.Hold {
        let held = Inbound.Held(arm: arm, what: what)
        opening.withLock { $0 = (held, rules) }
        return held.hold
    }

    /// The engine asks who may be reached (`Inbound.answer`). Once, for the whole process.
    static func install() { LibboxSetTailnetInboundOwner(owner) }
    private static let owner = Owner()

    private final class Owner: NSObject, LibboxTailnetInboundOwnerProtocol, @unchecked Sendable {
        func find(_ ipProtocol: Int32, localAddress: String?, localPort: Int32, peerAddress: String?, peerPort: Int32,
                                     ret0_: UnsafeMutablePointer<Int32>?) throws {
            let open = opening.withLock { $0 }
            let answer = Inbound.answer(ipProtocol: ipProtocol, local: localAddress ?? "", port: localPort,
                                        owner: open?.held.what.owner ?? 0, rules: open?.rules) {
                var error: NSError?
                let found = LibboxFindTailnetInboundListener(ipProtocol, localAddress, localPort, peerAddress, peerPort, &error)
                guard error == nil, let found else { return nil }
                return Inbound.Listener(id: found.id_, path: found.path, uid: found.uid)
            }
            switch answer {
            case .program(let id): ret0_?.pointee = id
            case .nobody: ret0_?.pointee = -1
            case .refused: ret0_?.pointee = -2
            // An error is "unknown": the packet is dropped and the next one asks again.
            case .unknown: throw Fail("The listening program is unknown")
            }
        }
    }
}

/// Engine values as libbox takes them.
final class StringList: NSObject, LibboxStringIteratorProtocol {
    private var items: [String]
    init(_ items: [String]) { self.items = items.reversed() }
    func hasNext() -> Bool { !items.isEmpty }
    func next() -> String { items.popLast() ?? "" }
    func len() -> Int32 { Int32(items.count) }
}
