import Foundation
import Synchronization

/// The profile a question or an edit was asked for: it goes when another is in use.
nonisolated struct Asked {
    private let profile: String?
    init(_ s: Setup) { profile = s.profile }
    func holds(_ s: Setup) -> Bool { s.profile == profile }
}

/// A newer edit supersedes an older one only where their targets overlap. Moves keep their remaining apps or websites.
nonisolated struct RouteEdits {
    enum Target: Hashable, Sendable {
        case app(String), site(String), defaultRoute, location(String), profile
        /// An app's or a website's route: what a move changes, one at a time.
        var moved: Bool { switch self { case .app, .site: true; default: false } }
    }
    struct Ticket: Hashable, Sendable { fileprivate var order: UInt64 }
    private var order: UInt64 = 0
    private var latest: [Target: UInt64] = [:]
    private var pending: [Ticket: Set<Target>] = [:]
    private var moves: Set<Ticket> = []

    mutating func begin(_ targets: Set<Target>, preserving: Set<Ticket> = [], move: Bool = false) -> Ticket {
        order += 1
        let ticket = Ticket(order: order)
        for (old, current) in pending where !preserving.contains(old) && Self.overlap(current, targets) {
            let remaining = current.subtracting(targets)
            if moves.contains(old), !targets.contains(.profile),
               current.intersection(targets).allSatisfy(\.moved), remaining.contains(where: \.moved) {
                pending[old] = remaining
            } else { finish(old) }
        }
        for target in targets { latest[target] = order }
        pending[ticket] = targets
        if move { moves.insert(ticket) }
        return ticket
    }

    private static func overlap(_ a: Set<Target>, _ b: Set<Target>) -> Bool {
        func assignments(_ targets: Set<Target>) -> Bool {
            targets.contains { if case .location = $0 { return false }; return true }
        }
        return !a.isDisjoint(with: b) || (a.contains(.profile) && assignments(b)) || (b.contains(.profile) && assignments(a))
    }

    func contains(_ ticket: Ticket) -> Bool { pending[ticket] != nil }
    func targets(_ ticket: Ticket) -> Set<Target> { pending[ticket] ?? [] }
    func remaining(_ change: AppMove.Assignments, in ticket: Ticket) -> AppMove.Assignments {
        let targets = targets(ticket)
        return change.filter { targets.contains(.app($0.key)) }
    }
    func remainingSites(_ change: SiteEdits.Assignments, in ticket: Ticket) -> SiteEdits.Assignments {
        let targets = targets(ticket)
        return change.filter { targets.contains(.site($0.key)) }
    }

    mutating func clearProfiles() {
        for (ticket, targets) in pending where targets.contains(.profile) { finish(ticket) }
    }

    /// Sharing a server also edits route locations. It cannot overwrite a location chosen since submission.
    mutating func include(_ targets: Set<Target>, in ticket: Ticket) -> Bool {
        guard let current = pending[ticket], targets.allSatisfy({ latest[$0, default: 0] <= ticket.order }) else { return false }
        for (other, current) in pending where other != ticket && !current.isDisjoint(with: targets) { finish(other) }
        for target in targets { latest[target] = ticket.order }
        pending[ticket] = current.union(targets)
        return true
    }

    mutating func finish(_ ticket: Ticket) { pending[ticket] = nil; moves.remove(ticket) }
    mutating func clear() { pending = [:]; moves = [] }
}

/// Undo and redo replay in submission order, including overlapping batches waiting for a limit answer.
@MainActor
final class MoveReplays {
    private var queue: [(ticket: RouteEdits.Ticket, start: (@escaping () -> Void) -> Void)] = []
    var tickets: Set<RouteEdits.Ticket> { Set(queue.map(\.ticket)) }

    func append(_ ticket: RouteEdits.Ticket, start: @escaping (@escaping () -> Void) -> Void) {
        queue.append((ticket, start))
        if queue.count == 1 { run() }
    }

    private func run() {
        guard let first = queue.first else { return }
        first.start { [weak self] in
            guard let self, self.queue.first?.ticket == first.ticket else { return }
            self.queue.removeFirst()
            self.run()
        }
    }
}

nonisolated enum AppMove {
    typealias Assignments = [String: String?]

    static func assignments(_ keys: some Sequence<String>, in setup: Setup) -> Assignments {
        Dictionary(uniqueKeysWithValues: Set(keys).map { ($0, setup.apps[$0]) })
    }

    static func apply(_ change: Assignments, to setup: inout Setup) {
        for (app, route) in change {
            // Undo may outlive a removed route. Resolve the default at commit, not at submission.
            let gone = route.map { $0 != DIRECT && $0 != BLOCK && setup.route($0) == nil } ?? false
            setup.apps[app] = gone ? nil : route
        }
        setup.requireKillSwitchForBlocks()
    }
}

/// Created only for an accepted move. Native undo/redo exchanges the history entry synchronously; the edit itself
/// can wait for a limit answer. Both snapshots belong to the accepted move.
@MainActor
final class MoveHistory {
    typealias Submit = (AppMove.Assignments, @escaping (Bool) -> Void) -> Void
    /// Raised when the setup is replaced whole (a restore): moves made before it name routes and apps of a setup that
    /// is gone, so none of them registers itself again, however late its answer comes.
    static var generation = 0
    private let generation = MoveHistory.generation
    private let before: AppMove.Assignments
    private let after: AppMove.Assignments
    private weak var undo: UndoManager?
    private let name: String
    private let submit: Submit
    private var replayID = UUID()
    private static let replayKey = UndoManager.UserInfoKey("app.unbraid.moveReplay")
    private var restoring = false

    init(before: AppMove.Assignments, after: AppMove.Assignments, undo: UndoManager, name: String, submit: @escaping Submit) {
        self.before = before; self.after = after; self.undo = undo; self.name = name; self.submit = submit
        register(back: true)
    }

    private func register(back: Bool) {
        guard let undo else { return }
        let automatic = undo.groupsByEvent
        undo.groupsByEvent = false
        undo.beginUndoGrouping()
        undo.registerUndo(withTarget: self) { [self] _ in
            MainActor.assumeIsolated {
                if restoring { register(back: !back) } else { replay(back: back) }
            }
        }
        undo.setActionName(name)
        undo.setActionUserInfoValue(replayID, forKey: Self.replayKey)
        undo.endUndoGrouping()
        undo.groupsByEvent = automatic
    }

    private func replay(back: Bool) {
        let id = UUID()
        replayID = id
        register(back: !back)
        submit(back ? before : after) { [self] applied in
            guard generation == Self.generation, !applied, replayID == id, let undo else { return }
            if undo.isUndoing || undo.isRedoing {
                Task { @MainActor [self] in restore(back: back, id: id) }
            } else { restore(back: back, id: id) }
        }
    }

    private func restore(back: Bool, id: UUID) {
        guard generation == Self.generation, replayID == id, let undo else { return }
        restoring = true
        defer { restoring = false }
        // Reverse only this replay's entry. Registering outside undo/redo would discard other moves' redo.
        let top = back ? undo.redoActionUserInfoValue(forKey: Self.replayKey) : undo.undoActionUserInfoValue(forKey: Self.replayKey)
        if top as? UUID == id {
            if back { undo.redo() } else { undo.undo() }
            return
        }
        undo.removeAllActions(withTarget: self)
        register(back: true)
        if !back {
            // Put a cancelled redo back on the redo stack without submitting another route change.
            undo.undoNestedGroup()
        }
    }
}

nonisolated struct Limit: Equatable, Sendable {
    var unit: String
    var perTunnel: Bool
    var value: Int?
    /// The plan has no cap of its own: only the user's figure warns.
    var noFixedCap = false
}

nonisolated enum Limits {
    struct Over: Equatable, Sendable {
        var provider: String
        var limit: Int
        /// What the change would make it: unbraid's tunnels and the connections other apps hold.
        var count: Int
        var unit: String
        /// How many of `count` are other apps' connections, where the provider says.
        var others = 0
        var noFixedCap = false
    }

    /// Connections a provider last counted for the account beyond unbraid's own (its other apps'), and when: trusted for
    /// half an hour, so a change is checked without asking the provider.
    private struct Count { var account: String; var others: Int; var at: Date }
    private static let counts = Mutex<[String: Count]>([:])
    static let fresh: TimeInterval = 30 * 60

    /// Only for the account it was counted for: another sign-in starts from nothing.
    static func others(_ provider: String, account: String?, now: Date = .now) -> Int {
        counts.withLock { all in
            guard let c = all[provider], c.account == account, (0..<fresh).contains(now.timeIntervalSince(c.at)) else { return 0 }
            return c.others
        }
    }

    /// Notes what `provider` counts in use for `account` (`all`, nil = not known) while unbraid runs `own` tunnels to it.
    /// `ownAfter`: unbraid's tunnels once the answer came: a different figure makes the count unreliable, and it is dropped.
    static func counted(_ provider: String, account: String, all: Int?, own: Int, ownAfter: Int? = nil, now: Date = .now) {
        counts.withLock { counts in
            guard let all, own == (ownAfter ?? own) else { counts[provider] = nil; return }
            counts[provider] = Count(account: account, others: max(all - own, 0), at: now)
        }
    }

    /// Forgets the counts of providers no longer signed in.
    static func forgetExcept(_ providers: Set<String>) { counts.withLock { $0 = $0.filter { providers.contains($0.key) } } }

    static func units(_ n: Int, _ unit: String) -> String { "\(n) \(unit)\(n == 1 ? "" : "s")" }

    /// `all`: what the provider counts in use, never shown as fewer than unbraid's own (a count can lag a moment behind).
    static func line(_ name: String, _ limit: Int?, _ unit: String, _ n: Int, all: Int? = nil, noFixedCap: Bool = false) -> String {
        if noFixedCap { return "unbraid is using \(n) \(name) \(unit)\(n == 1 ? "" : "s")." + (limit.map { " Your warning is set to \($0)." } ?? "") }
        let all = all.map { max($0, n) }
        if let limit, let all {
            return "\(name) allows \(units(limit, unit)). \(all == 1 ? "1 is" : "\(all) are") in use, \(all == n ? "" : "\(n) of them ")by unbraid."
        }
        if let limit { return "\(name) allows \(units(limit, unit)). unbraid is using \(n). Your other devices aren't counted." }
        return "unbraid is using \(n) \(name) \(unit)\(n == 1 ? "" : "s"). Check how many your plan allows: over the limit, routes can stop working without an error."
    }

    static func title(noFixedCap: Bool) -> String { noFixedCap ? "Over your connection warning" : "Over your plan's limit" }

    /// `others` of the `n` are other apps' connections, where the provider says.
    static func warning(_ name: String, _ limit: Int, _ unit: String, _ n: Int, others: Int = 0, noFixedCap: Bool = false) -> String {
        if noFixedCap { return "You set a warning at \(units(limit, unit)) for \(name). This would make it \(n)." }
        let share = others > 0 ? ", \(others == 1 ? "1 of them" : "\(others) of them") in your other apps" : ""
        return "\(name) allows \(units(limit, unit)). This would make it \(n)\(share). Over the limit, routes can stop working without an error."
    }
    static func full(_ name: String, _ limit: Int?, _ unit: String) -> String {
        "All \(limit.map { "\($0) " } ?? "")\(name) \(unit)s are in use. Sign out another device, then try again."
    }
    /// Providers whose plans name no number of connections.
    static func noFixedCap(_ provider: String) -> Bool { ["pia", "surfshark", "windscribe"].contains(provider) }
    static func dropping(_ route: String, _ name: String, _ unit: String, noFixedCap: Bool = false) -> String {
        noFixedCap ? "\(route) keeps dropping." : "\(route) keeps dropping. \(name) may be over its \(unit) limit."
    }
    static func effective(_ limit: Limit, _ own: String?) -> Int? {
        if let own, let n = Int(own), (1...999).contains(n) { return n }
        return limit.value
    }

    /// Unpinned routes may pick different servers. A pin shares only when its complete saved identity and protocol match.
    static func tunnels(_ setup: Setup, _ provider: String, links: [String: Link] = [:]) -> Int {
        let routes = setup.activeRoutes.filter { !$0.imported && $0.loc.provider == provider }
        if routes.allSatisfy({ links[$0.id] != nil }) {
            return Set(routes.compactMap { r in links[r.id].map { Compiler.linkKey(r, $0) } }).count
        }
        struct Identity: Hashable { var server: String?; var city: String?; var proto: String?; var route: String? }
        return Set(routes.map { r in
            // AirVPN by host and name: it gives every server of a country one host name.
            Identity(server: r.loc.pinned.map { $0.host.isEmpty ? $0.name.lowercased() : provider == "airvpn" ? "\($0.host.lowercased())|\($0.name.lowercased())" : $0.host.lowercased() },
                     city: r.loc.pinCity, proto: r.loc.proto, route: r.loc.pinned == nil ? r.id : nil)
        }).count
    }

    /// Separate tunnels actually running to `provider`: routes with an installed link, sharing one when they share a tunnel.
    static func running(_ setup: Setup, _ provider: String, links: [String: Link]) -> Int {
        Set(setup.activeRoutes.filter { !$0.imported && $0.loc.provider == provider }.compactMap { r in links[r.id].map { Compiler.linkKey(r, $0) } }).count
    }

    /// Whether `provider` is on either side of an active Via in `setup`: a route and the route it goes through can't share
    /// one server (there they're refused as on the same server), so the offer must not try. A one-tunnel Via counts: its
    /// entry needs a server of its own even though it runs no tunnel (`Route.viaNative`). Android's `Ui.guarded`.
    static func paired(_ setup: Setup, _ provider: String) -> Bool {
        setup.activeRoutes.contains { r in
            r.via != nil && (r.loc.provider == provider || setup.route(r.via)?.loc.provider == provider)
        }
    }

    /// The one route of `provider` that runs as saved, with its server, when putting the provider's routes on that server
    /// is safe: never while the provider is paired with a Via in `proposed` (the setup the change would make, `setup` when
    /// nil), since that would pin a route and its entry to one server.
    static func shareAnchor(_ setup: Setup, running: Setup?, servers: [String: Server], provider: String,
                            proposed: Setup? = nil) -> (Route, Server)? {
        guard !paired(proposed ?? setup, provider) else { return nil }
        let running = running?.activeRoutes ?? []
        let routes = setup.activeRoutes.filter { r in
            !r.imported && r.loc.provider == provider &&
            running.contains(where: { $0.id == r.id && $0.loc == r.loc }) && servers[r.id] != nil
        }
        guard routes.count == 1, let route = routes.first, let server = servers[route.id] else { return nil }
        return (route, server)
    }

    /// Whether an offer to use `server` for `provider`'s routes may still apply, judged as the offer was: the anchor still
    /// runs as saved there, and `proposed` (the pending change on today's setup, `setup` when nil) has the provider on
    /// neither side of a Via, so an offer from before a Via was set can't pin a route and its entry to one server, and one
    /// the pending change is about to pair can't either. Saving or removing the Via leaves the answer as the offer's.
    static func stillShareable(_ setup: Setup, running: Setup?, servers: [String: Server], provider: String,
                               anchor: Route, server: Server, proposed: Setup? = nil) -> Bool {
        guard let (now, sv) = shareAnchor(setup, running: running, servers: servers, provider: provider, proposed: proposed) else { return false }
        return now.id == anchor.id && now.loc == anchor.loc && sv == server
    }

    /// The first provider counted per tunnel that `new` takes over its known limit with more tunnels than `old` had, counting
    /// the connections its other apps hold (`others`, 0 where the provider doesn't say).
    static func over(_ old: Setup, _ new: Setup, oldLinks: [String: Link] = [:], newLinks: [String: Link] = [:],
                     others: (String) -> Int = { _ in 0 }, limits: (String) -> Limit?) -> Over? {
        var seen: Set<String> = []
        for route in new.activeRoutes where !route.imported {
            let p = route.loc.provider
            guard seen.insert(p).inserted, let l = limits(p), l.perTunnel, let max = effective(l, new.opt(p, "limit")) else { continue }
            let own = tunnels(new, p, links: newLinks), other = others(p)
            if own + other > max && own > tunnels(old, p, links: oldLinks) { return Over(provider: p, limit: max, count: own + other, unit: l.unit, others: other, noFixedCap: l.noFixedCap) }
        }
        return nil
    }
}

/// Temporary routes belong to one run, even if another run starts before cleanup finishes.
nonisolated struct TestingOwner: Sendable {
    private(set) var token: UUID?
    private(set) var routes: Set<String> = []
    mutating func begin(_ routes: Set<String>) -> UUID {
        let id = UUID(); token = id; self.routes = routes; return id
    }
    mutating func end(_ id: UUID) -> Bool {
        guard token == id else { return false }
        clear(); return true
    }
    mutating func clear() { token = nil; routes = [] }
}

nonisolated enum TestingRoutes {
    struct Selection { var routes: Set<String> = []; var errors: [String: String] = [:] }
    static func choose(_ ids: [String], setup: Setup, others: (String) -> Int = { _ in 0 }, limits: (String) -> Limit?) -> Selection {
        var result = Selection()
        let active = Set(setup.activeRoutes.map(\.id))
        for id in ids {
            guard let route = setup.route(id), !active.contains(id) else { continue }
            var old = setup; old.testing = result.routes
            var next = old; next.testing.insert(id)
            if route.nbExit != nil, setup.viaProblem(route) != nil {
                result.errors[id] = "The route can't be used for the test."
            } else if let node = route.nbExit,
                      let used = Compiler.netbirdExitChoice(old, old.activeRoutes)?.nbExit, node != used {
                result.errors[id] = "NetBird uses one exit node at a time, and another route uses it."
            } else if let node = route.tsExit, let used = old.tsExit, node != used {
                result.errors[id] = "Tailscale has one exit node at a time, and another route uses it."
            } else if let over = Limits.over(old, next, others: others, limits: limits) {
                let name = Providers.get(over.provider)?.name ?? over.provider
                result.errors[id] = "\(name) allows \(Limits.units(over.limit, over.unit)), all in use."
            } else { result.routes.insert(id) }
        }
        return result
    }
}
