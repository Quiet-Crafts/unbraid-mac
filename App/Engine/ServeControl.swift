import Foundation
import Observation

/// Only the visible section asks for rows. A late answer can't undo a change.
@MainActor @Observable
final class ServeControl {
    private(set) var rows: [TailnetServe.Row]?
    private(set) var unavailable = false
    private(set) var saving = false
    private(set) var failed = false
    @ObservationIgnored private var generation = 0
    private var account: String { Store.shared.setup.home.tsAccount ?? "" }

    func watch() async {
        while !Task.isCancelled {
            if !saving { await load() }
            do { try await Task.sleep(for: .seconds(2)) } catch { return }
        }
    }

    private func load() async {
        let mine = generation, account = account
        let reply: [String: String]? = await EngineLink.call { $0.serveList(account, reply: $1) }
        guard !Task.isCancelled, mine == generation, account == self.account else { return }
        rows = reply?["value"].flatMap { try? JSONDecoder().decode([TailnetServe.Row].self, from: Data($0.utf8)) }
        unavailable = rows == nil
    }

    func check(_ target: Int) async -> TailnetServe.Check {
        guard TailnetServe.targets.contains(target) else { return .invalid }
        let account = account
        let reply: [String: String]? = await EngineLink.call { $0.serveCheck(account, target: target, reply: $1) }
        guard account == self.account, let json = reply?["value"] else { return .unknown }
        return (try? JSONDecoder().decode(TailnetServe.Check.self, from: Data(json.utf8))) ?? .unknown
    }

    func add(_ target: Int, web: Bool, shown: String) {
        let account = account
        save { proxy, at, reply in proxy.serveAdd(account, target: target, web: web, shown: shown, at: at, reply: reply) }
    }

    func change(_ entry: TailnetServe.Entry, _ action: String) {
        guard let data = try? JSONEncoder().encode(entry) else { return }
        let account = account
        save { proxy, at, reply in proxy.serveChange(account, entry: data, action: action, at: at, reply: reply) }
    }

    private func save(_ send: @escaping @Sendable (CommandXPCProtocol, UInt64, @escaping @Sendable ([String: String]) -> Void) -> Void) {
        guard !saving else { return }
        generation += 1
        saving = true
        let at = DispatchTime.now().uptimeNanoseconds
        Task {
            let reply: [String: String]? = await EngineLink.call { send($0, at, $1) }
            failed = reply?["result"] != "ok"
            await load()
            saving = false
        }
    }
}
