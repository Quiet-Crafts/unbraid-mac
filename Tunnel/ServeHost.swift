import Foundation
@preconcurrency import Libbox
import Synchronization

enum ServeHost {
    typealias Entry = TailnetServe.Entry
    private static let choices = Taildrop.Choices(read: { try PacketTunnelProvider.vault.open($0) },
                                                  write: { PacketTunnelProvider.vault.write($0, $1) },
                                                  name: { "serve-\($0)" })

    private static func listener(_ address: String, _ port: Int32) -> Inbound.Listener? {
        var error: NSError?
        let found = LibboxFindTailnetInboundListener(6, address, port, address, 1, &error)
        guard error == nil, let found else { return nil }
        return .init(id: found.id_, path: found.path, uid: found.uid)
    }

    private static func listeners(_ target: Int) -> [Inbound.Listener?] {
        guard TailnetServe.targets.contains(target) else { return [] }
        return ["127.0.0.1", "::1"].map { listener($0, Int32(target)) }
    }

    // The callback never takes the gate's lock, even while the engine is dropping connections.
    private struct Opening { var uid: uid_t; var entries: [Entry] }
    private static let opening = Mutex<Opening?>(nil)
    private static let owner = Owner()
    static func install() { LibboxSetTailnetServeOwner(owner) }

    private final class Owner: NSObject, LibboxTailnetServeOwnerProtocol, @unchecked Sendable {
        func allowTailnetServe(_ address: String?, port: Int32) -> Bool {
            guard let address, address == "127.0.0.1" || address == "::1",
                  TailnetServe.targets.contains(Int(port)) else { return false }
            let found = listener(address, port)
            guard let open = opening.withLock({ $0 }) else { return false }
            return TailnetServe.allows(open.entries, target: Int(port), owner: open.uid, listener: found)
        }
    }

    private struct Run {
        var asleep = false
        var compiled: Int?
        var account: String?
        let gate = Taildrop.Gate { on in
            if !on {
                opening.withLock { $0 = nil }
                _ = LibboxSetTailnetServe("[]")
            }
        }
    }
    private static let run = Mutex(Run())

    /// [checked]: the configuration as checked, not as run (`ConfigVet.owned` puts the user in the state folder's name).
    static func started(_ engine: Int, checked config: String) {
        let account = TailnetServe.account(config)
        run.withLock { $0.compiled = account == nil ? nil : engine; $0.account = account }
    }

    static func close() { run.withLock { $0.gate.close() } }

    /// The engine stopped: a sleep it didn't wake from isn't the next one's.
    static func stopped() { run.withLock { $0.asleep = false; $0.gate.close() } }

    static func sleep() { run.withLock { $0.asleep = true; $0.gate.close() } }

    static func wake(owner: uid_t?, engine: Int?) {
        run.withLock { $0.asleep = false }
        arm(owner: owner, engine: engine)
    }

    private static func selected(_ uid: uid_t, _ account: String) -> Bool {
        guard account.isEmpty || ConfigVet.validAccount(account) else { return false }
        do { return try (PacketTunnelProvider.vault.open("sharing-\(uid)") ?? Data()) == Data(account.utf8) }
        catch { return false }
    }

    static func arm(owner: uid_t?, engine: Int?) {
        let (ticket, account) = run.withLock { ($0.gate.renew(), $0.account) }
        guard let owner, let account else { return }
        let choice = choices.state(owner)
        let matches = selected(owner, account)
        run.withLock { r in
            guard !r.asleep, r.gate.ticket() == ticket else { return }
            guard matches, Taildrop.mayOpen(owner: owner, engine: engine, compiled: r.compiled, choice: choice),
                  case .on(let record) = choice, let entries = record.serve, TailnetServe.valid(entries) else {
                r.gate.close()
                return
            }
            opening.withLock { $0 = Opening(uid: owner, entries: entries) }
            if !LibboxSetTailnetServe(TailnetServe.json(entries)) { r.gate.close() }
        }
    }

    @discardableResult
    static func turnOff(_ uid: uid_t) -> Bool {
        choices.off(uid, at: DispatchTime.now().uptimeNanoseconds, close: {
            if let owner = PacketTunnelProvider.owner, owner != uid { return }
            close()
        }, delete: {}) ?? false
    }

    static func noting(_ uid: uid_t, identity: String) {
        if !choices.noting(uid, identity: identity) { turnOff(uid) }
    }

    private static func entries(_ uid: uid_t, _ account: String) -> [Entry]? {
        let ticket = run.withLock { $0.gate.ticket() }
        let matches = selected(uid, account)
        let state = matches ? choices.state(uid) : .unknown
        if case .on(let record) = state, let list = record.serve, TailnetServe.valid(list) { return list }
        // A missing or unreadable choice also shuts an earlier opening, never a newer one.
        run.withLock { r in
            if r.account == account, r.gate.ticket() == ticket, opening.withLock({ $0?.uid == uid }) { r.gate.close() }
        }
        return state == .off ? [] : nil
    }

    static func rows(_ uid: uid_t, account: String) -> [String: String] {
        guard let list = entries(uid, account) else { return [:] }
        let states = PacketTunnelProvider.serveStatus(uid, account: account).flatMap {
            try? JSONDecoder().decode([TailnetServe.Status].self, from: Data($0.utf8))
        } ?? []
        let rows = list.map { entry in
            TailnetServe.Row(entry: entry, name: entry.name, status: states.first { $0.Port == entry.port },
                             listening: TailnetServe.listening(entry, owner: uid, listeners: listeners(entry.target)))
        }
        return encoded(rows)
    }

    static func encoded(_ value: some Encodable) -> [String: String] {
        guard let data = try? JSONEncoder().encode(value) else { return [:] }
        return ["value": String(decoding: data, as: UTF8.self)]
    }

    static func check(_ uid: uid_t, account: String, target: Int) -> TailnetServe.Check {
        guard let list = entries(uid, account) else { return .unknown }
        return TailnetServe.check(target, in: list, owner: uid, listeners: listeners(target))
    }

    static func add(_ uid: uid_t, account: String, target: Int, web: Bool, shown: String, at: UInt64) -> Bool {
        guard case .found(let path) = check(uid, account: account, target: target), path.utf8.elementsEqual(shown.utf8) else { return false }
        return edit(uid, account, at) { list in
            guard let port = TailnetServe.port(target, web: web, in: list) else { return false }
            list.append(.init(port: port, target: target, web: web, program: path, on: true))
            return true
        }
    }

    static func change(_ uid: uid_t, account: String, entry: Data, action: String, at: UInt64) -> Bool {
        guard let asked = try? JSONDecoder().decode(Entry.self, from: entry) else { return false }
        return edit(uid, account, at) { list in
            guard let i = list.firstIndex(of: asked), list[i].program.utf8.elementsEqual(asked.program.utf8) else { return false }
            switch action {
            case "remove": list.remove(at: i)
            case "on", "off": list[i].on = action == "on"
            default: return false
            }
            return true
        }
    }

    private static func edit(_ uid: uid_t, _ account: String, _ at: UInt64, change: (inout [Entry]) -> Bool) -> Bool {
        guard at <= DispatchTime.now().uptimeNanoseconds, var list = entries(uid, account) else { return false }
        let old = list
        guard change(&list), TailnetServe.valid(list) else { return false }
        return choices.turnOn(uid, at: at) { record in
            guard (record.serve ?? []) == old else { return false }
            record.serve = list
            return true
        }
    }
}
