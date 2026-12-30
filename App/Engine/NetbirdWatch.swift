import Foundation

@MainActor final class NetbirdWatch {
    struct Context {
        let ask: NbStatus.Ask
        let running: Compiler.Input
        let saved: Setup
        let canChange: Bool
    }

    private var task: Task<Void, Never>?
    private var shown: NbStatus?
    private var account: String?
    private var map = NbStatus.Rules()
    private var pacing = NbReloads()

    func rules(for setup: Setup, saved: Setup) -> NbStatus.Rules {
        guard setup.netbird, let key = setup.home.nbAccount, key == saved.home.nbAccount else { return .init() }
        if account == key { return map }
        return Store.shared.netbirdRules(for: key) ?? .init()
    }

    func follow(account: String?, context: @escaping @MainActor () -> Context?, show: @escaping @MainActor (NbStatus?) -> Void,
                changed: @escaping @MainActor (NbStatus.Change) -> Void) {
        if account != self.account {
            stop(show: show)
            self.account = account
            map = account.flatMap { Store.shared.netbirdRules(for: $0) } ?? .init()
            pacing = NbReloads()
        }
        guard context() != nil else { return stop(show: show) }
        guard task == nil else { return }
        task = Task { [weak self] in
            guard let self else { return }
            while !Task.isCancelled, let asked = context()?.ask {
                let data: Data?? = await EngineLink.call(timeout: 5) { proxy, reply in
                    if proxy.netbirdStatus?(reply: reply) == nil { reply(nil) }
                }
                guard !Task.isCancelled else { return }
                if let current = context(), current.ask == asked {
                    let status = NbStatus.parse(data ?? nil)
                    publish(status, show)
                    if let status {
                        if status.running {
                            Store.shared.saveNetbirdRules(.report(status, for: current.running.setup), exitNodes: status.exitNodes, account: asked.account)
                        }
                        if current.canChange {
                            accept(status, current, changed)
                        } else {
                            let home = current.saved.home, next = status.afterRegistration(home, asked: asked)
                            if home != next { changed(.init(ask: asked, before: home, after: next, reload: false)) }
                        }
                    }
                } else {
                    publish(nil, show)
                }
                try? await Task.sleep(for: .seconds(5))
            }
            if !Task.isCancelled { stop(show: show) }
        }
    }

    func stop(show: @MainActor (NbStatus?) -> Void) {
        task?.cancel()
        task = nil
        publish(nil, show)
    }

    private func publish(_ status: NbStatus?, _ show: @MainActor (NbStatus?) -> Void) {
        guard shown != status else { return }
        shown = status
        show(status)
    }

    private func accept(_ status: NbStatus, _ context: Context, _ changed: @MainActor (NbStatus.Change) -> Void) {
        let old = context.saved.home
        var due = false, moved = false
        if status.running {
            let setup = context.running.setup
            let before = NbStatus.Rules(context.running).used(in: setup)
            let report = NbStatus.Rules.report(status, for: setup)
            let after = report.used(in: setup)
            let nets = before != after
            let dns = status.dnsRoutes
            let named = nets ? !Self.sameAnswers(dns, old.nbDns) : dns != old.nbDns
            let oldExits = before.offered ?? Set(setup.activeRoutes.compactMap(\.nbExit))
            let newExit = !(after.offered ?? []).isSubset(of: oldExits)
            due = (nets || named) && pacing.due(before.nets, after.nets,
                                               now: Int64(DispatchTime.now().uptimeNanoseconds / 1_000_000), dns: named || newExit)
            if !nets || due { map = report }
            moved = nets && due
        }
        let filter = status.running ? Self.reachedFilter(context.running, still: context.saved) : nil
        let next = status.savedHome(old, asked: context.ask, filter: filter, namesDue: due)
        if moved || old != next { changed(.init(ask: context.ask, before: old, after: next, reload: moved)) }
    }

    private static func sameAnswers(_ a: [TsDns.Route], _ b: [TsDns.Route]) -> Bool {
        a.map(\.names) == b.map(\.names) && a.map { $0.servers.map(\.addr) } == b.map { $0.servers.map(\.addr) }
    }

    private static func reachedFilter(_ input: Compiler.Input, still saved: Setup) -> String? {
        let setup = input.setup, filter = setup.prefs.filter
        guard let server = filter.server, !server.byName, Compiler.isPrivate(server.address),
              saved.home.netbird, saved.prefs.filter.server?.address == server.address,
              Compiler.homeVia(setup, server, nb: Compiler.nbHome(setup, input.nbNets)) == Compiler.nbTag else { return nil }
        let uses = setup.activeRoutes.contains { !input.blocked.contains($0.id) } && filter.routes
            || filter.direct && setup.defaultRoute == DIRECT
            || setup.apps.contains { filter.through($0.key) && $0.value == DIRECT }
        return uses || setup.home.nbFilter == server.address ? server.address : nil
    }
}
