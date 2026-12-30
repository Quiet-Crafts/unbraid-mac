import Foundation
import Observation

/// Exit addresses are kept only while the app runs. A visible page or panel starts the checks.
@MainActor @Observable final class ExitCheck {
    static let shared = ExitCheck()
    private(set) var state = ExitCheckState()
    private(set) var checking = false
    @ObservationIgnored private var nextAttempt = Date.distantPast
    @ObservationIgnored private var visible = Set<UUID>()
    @ObservationIgnored private var task: Task<Void, Never>?
    @ObservationIgnored private var revision = 0
    @ObservationIgnored private var checkingEngine: Int?
    @ObservationIgnored private var running = false
    @ObservationIgnored private lazy var changes = ChangeObserver(read: { [weak self] in
        guard let self else { return }
        _ = (self.vpn.state, self.vpn.tags, self.vpn.running, self.vpn.probe?.port, Store.shared.accounts)
    }, reconcile: { @MainActor [weak self] in self?.refresh() })
    private let vpn = Connection.shared

    private init() { changes.start() }

    #if DEBUG
    /// How many views say they show exit addresses (tools/debug.sh watchers).
    var visibleCount: Int { visible.count }
    #endif

    func watch(_ id: UUID, visible: Bool) {
        let wasVisible = !self.visible.isEmpty
        if visible { self.visible.insert(id) } else { self.visible.remove(id) }
        if wasVisible != !self.visible.isEmpty { refresh(force: true) }
    }

    private struct Live {
        var engine: Int?
        var routes: [String: ExitRoute]
        var offline: Set<String>
        var online: Set<String>
        var answering: Set<String>
    }

    private func live() -> Live {
        let v = vpn.state
        let engine = v.phase == .on && vpn.probe != nil ? v.runState.engineStarts : nil
        let accounts = Running.fingerprints(Store.shared.accounts)
        // The accepted tags below include the engine's website domain and any proxy overrides.
        let routes: [String: ExitRoute] = engine == nil ? [:] : (vpn.running?.routes ?? []).reduce(into: [:]) { out, route in
            guard route.id != DIRECT, route.id != BLOCK, v.blocked[route.id] == nil,
                  let tag = vpn.tags[route.id], tag != "direct", tag != "block" else { return }
            out[route.id] = ExitRoute(tag: tag, server: v.servers[route.id], route: route, owner: accounts[route.loc.provider] ?? "")
        }
        let nodes = v.tsExitNodes.map(\.exitDevice)
        let offline: Set<String> = engine == nil ? [] : RouteHealth.offlineTsExits(routes.values.map(\.route), servers: v.servers,
                                                                                    state: v.tsState, nodes: nodes)
        let online: Set<String> = engine == nil || v.tsState != "Running" ? [] : Set(routes.compactMap { id, route in
            guard let ip = route.route.tsExit, v.servers[id]?.host == ip, RouteHealth.device(ip, in: nodes)?.online == true else { return nil }
            return id
        })
        let answering: Set<String> = engine == nil ? [] : Set(v.answering).intersection(routes.keys)
        return Live(engine: engine, routes: routes, offline: offline, online: online, answering: answering)
    }

    private func refresh(force: Bool = false) {
        let live = live()
        let changed = state.engine != live.engine || state.routes != live.routes || state.offline != live.offline || state.online != live.online
            || state.answering != live.answering
        guard changed || force else { return }
        // Health changes let the round in flight finish; a new engine or route stops it.
        let restarts = state.engine != live.engine || state.routes != live.routes
        if changed {
            state.update(engine: live.engine, routes: live.routes, offline: live.offline, online: live.online, answering: live.answering)
        }
        if restarts || force {
            if let checkingEngine { state.cancelAttempt(engine: checkingEngine); self.checkingEngine = nil }
            if changed { nextAttempt = Date().addingTimeInterval(3) }
            revision += 1
            task?.cancel(); task = nil; running = false; checking = false
            start()
        } else if !running {
            nextAttempt = Date().addingTimeInterval(3)
            start()
        }
    }

    private func start() {
        guard !visible.isEmpty, state.engine != nil, !state.pending.isEmpty, !state.exhausted else { return }
        let current = revision
        running = true
        task = Task { [weak self] in await self?.run(current) }
    }

    private var tsSwitching: Bool { Store.shared.tsTestNode || SpeedTest.shared.testingNode }

    /// A speed test that switched Tailscale's exit is running, ran since the round began, or held it from the start.
    private func switchedDuring(_ tests: Int, from started: Bool) -> Bool {
        started || tsSwitching || (SpeedTest.shared.tests != tests && SpeedTest.shared.run?.exit.hasPrefix(SpeedTest.node) == true)
    }

    private func run(_ revision: Int) async {
        defer {
            if revision == self.revision {
                running = false
                checking = false
                checkingEngine = nil
            }
        }
        while !Task.isCancelled {
            do { try await Task.sleep(for: .seconds(max(0, nextAttempt.timeIntervalSinceNow))) } catch { return }
            guard revision == self.revision, let engine = state.engine, let endpoint = vpn.probe else { return }
            let routes = state.begin()
            guard !routes.isEmpty else { return }
            // A speed test of another Tailscale exit node switches the one Tailscale tag's exit for its length: what comes
            // back through it is that node's address, not the route's.
            let tests = SpeedTest.shared.tests
            let startedSwitched = tsSwitching
            var tags = Set(routes.values.map(\.tag))
            if startedSwitched { tags.remove(Compiler.tsTag) }
            guard !tags.isEmpty else {
                state.cancelAttempt(engine: engine)
                nextAttempt = Date().addingTimeInterval(10)
                continue
            }
            checkingEngine = engine
            checking = true
            _ = await Self.ask(tags, probe: endpoint) { [weak self] tag, answer in
                await self?.publish(tag, answer, engine: engine, routes: routes, revision: revision, tests: tests, startedSwitched: startedSwitched)
            }
            guard !Task.isCancelled, revision == self.revision else { return }
            if switchedDuring(tests, from: startedSwitched) {
                state.spoil(ExitCheckState.spoiled(Compiler.tsTag, checked: routes, switched: true), engine: engine)
            }
            checkingEngine = nil
            checking = false
            nextAttempt = Date().addingTimeInterval(Double([10, 20, 40, 40][min(max(state.attempts - 1, 0), 3)]))
            if state.pending.isEmpty || state.exhausted { return }
        }
    }

    private func publish(_ tag: String, _ answer: String?, engine: Int, routes: [String: ExitRoute], revision: Int, tests: Int,
                         startedSwitched: Bool) {
        guard revision == self.revision else { return }
        if tag == Compiler.tsTag, switchedDuring(tests, from: startedSwitched) { return }
        let live = live()
        let tagged = routes.filter { _, route in
            route.tag == tag && state.canPublish(route, engine: engine, liveEngine: live.engine, live: live.routes[route.route.id],
                                                 offline: live.offline.contains(route.route.id))
        }
        guard !tagged.isEmpty else { return }
        state.accept(answer.map { [tag: $0] } ?? [:], engine: engine, routes: tagged)
    }

    /// Requests stay inside the engine's authenticated tunnel proxy.
    nonisolated static func ask(_ tags: Set<String>, probe: Probe.Endpoint,
                                report: @escaping @Sendable (String, String?) async -> Void) async -> Bool {
        await ExitProbe.ask(tags, request: { tag, host in
            guard let data = try? await Probe.get(tag: tag, host: host, path: "/cdn-cgi/trace", probe: probe, max: 4096),
                  let text = String(data: data, encoding: .utf8) else { return nil }
            return ExitAddress.parse(text)
        }, report: report)
    }
}
