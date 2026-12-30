import Foundation

/// Whether an exit's answer taken on server [was] still holds for [live]. An imported WireGuard peer has a key but no
/// provider IP: renaming it leaves its tunnel in place.
nonisolated func sameExit(_ was: Server?, _ live: Server?) -> Bool {
    guard let was, let live else { return was == live }
    if was == live { return true }
    guard live.ip.isEmpty, !live.publicKey.isEmpty else { return false }
    var renamed = was
    renamed.name = live.name
    return renamed == live
}

/// The running route and tunnel an answer belongs to.
nonisolated struct ExitRoute: Equatable, Sendable {
    var tag: String
    var server: Server?
    var route: Route
    var owner: String

    func sameCarrier(as other: ExitRoute) -> Bool {
        tag == other.tag && sameExit(server, other.server) && owner == other.owner && StatsMath.idOf(route) == StatsMath.idOf(other.route)
    }
}

/// In-memory answers and the attempt budget for one engine start.
nonisolated struct ExitCheckState {
    private(set) var engine: Int?
    private var budgetEngine: Int?
    private(set) var routes: [String: ExitRoute] = [:]
    private(set) var answers: [String: String] = [:]
    /// Route id → when its latest attempt ended without an answer.
    private(set) var failed: [String: Date] = [:]
    private(set) var attempts = 0
    private(set) var offline: Set<String> = []
    private(set) var online: Set<String> = []
    private(set) var answering: Set<String> = []
    /// Route id -> the Tailscale exit device it went offline on, until that same device is explicitly online.
    private var wentOffline: [String: String] = [:]
    /// Routes that already spent the one extra try after exhaustion when their own health recovered.
    private var recovered: Set<String> = []
    /// Recovered routes whose one extra try is waiting to begin.
    private var owed: Set<String> = []

    mutating func update(engine: Int?, routes: [String: ExitRoute], offline: Set<String> = [], online: Set<String> = [],
                         answering: Set<String> = []) {
        let oldAnswering = self.engine == engine ? self.answering : []
        if self.engine != engine {
            answers = [:]
            failed = [:]
            self.answering = []
            recovered = []
            owed = []
        }
        if let engine, budgetEngine != engine {
            budgetEngine = engine
            attempts = 0
            failed = [:]
            recovered = []
            owed = []
        }
        self.engine = engine
        let ownerChanged = routes.contains { id, route in self.routes[id].map { $0.owner != route.owner } ?? false }
        if ownerChanged { answers = [:]; failed = [:]; recovered = []; owed = [] }
        answers = answers.filter { id, _ in
            guard let next = routes[id], let old = self.routes[id] else { return false }
            return next.sameCarrier(as: old)
        }
        failed = failed.filter { id, _ in
            guard let next = routes[id], let old = self.routes[id] else { return false }
            return next.sameCarrier(as: old) && answers[id] == nil
        }
        recovered = recovered.filter { id in
            guard let next = routes[id], let old = self.routes[id] else { return false }
            return next.sameCarrier(as: old)
        }
        owed = owed.filter { id in
            guard let next = routes[id], let old = self.routes[id] else { return false }
            return next.sameCarrier(as: old)
        }
        let back = Set(wentOffline.compactMap { id, ip -> String? in
            guard !offline.contains(id), let route = routes[id], route.route.tsExit == ip, online.contains(id) else { return nil }
            return id
        })
        wentOffline = wentOffline.filter { id, ip in
            guard let route = routes[id], route.route.tsExit == ip, !back.contains(id) else { return false }
            return true
        }
        for id in offline {
            if let ip = routes[id]?.route.tsExit { wentOffline[id] = ip }
        }
        self.offline = offline
        self.online = online
        for id in offline {
            answers[id] = nil
            failed[id] = nil
        }
        owed.subtract(offline)
        recovered.subtract(offline)
        self.routes = routes
        let newly = answering.subtracting(oldAnswering)
        self.answering = answering
        let recoveredNow = Set(newly.filter { routes[$0] != nil && answers[$0] == nil && !offline.contains($0) })
        let grants = recoveredNow.subtracting(recovered)
        let extra = grants.union(back)
        if !extra.isEmpty {
            if attempts >= 4 {
                attempts = 3
                recovered.formUnion(grants)
                if back.isEmpty { owed.formUnion(grants) }
            } else if !owed.isEmpty {
                recovered.formUnion(grants)
                owed.formUnion(extra)
            }
        }
    }

    var pending: [String: ExitRoute] { routes.filter { answers[$0.key] == nil && !offline.contains($0.key) } }
    var exhausted: Bool { attempts >= 4 }

    mutating func begin() -> [String: ExitRoute] {
        guard engine != nil else { return [:] }
        if !owed.isEmpty {
            owed.formIntersection(pending.keys)
            if !owed.isEmpty {
                let work = pending.filter { owed.contains($0.key) }
                owed.subtract(work.keys)
                attempts += 1
                return work
            }
        }
        guard !exhausted else { return [:] }
        let work = pending
        if !work.isEmpty { attempts += 1 }
        return work
    }

    mutating func cancelAttempt(engine: Int) {
        if budgetEngine == engine, attempts > 0 { attempts -= 1 }
    }

    mutating func accept(_ values: [String: String], engine: Int, routes: [String: ExitRoute]) {
        guard self.engine == engine else { return }
        for (id, route) in routes where self.routes[id]?.sameCarrier(as: route) == true {
            if let answer = values[route.tag] {
                answers[id] = answer
                failed[id] = nil
            } else {
                failed[id] = Date()
            }
        }
    }

    /// Whether an answer for [route] taken on [engine] may still be published: the same engine and carrier still run,
    /// and the route is not offline now.
    func canPublish(_ route: ExitRoute, engine: Int, liveEngine: Int?, live: ExitRoute?, offline: Bool) -> Bool {
        guard self.engine == engine, liveEngine == engine, !offline, !self.offline.contains(route.route.id) else { return false }
        guard let current = routes[route.route.id], current.sameCarrier(as: route) else { return false }
        guard let live, live.sameCarrier(as: route) else { return false }
        return true
    }

    /// Routes of [tag] whose answers a Tailscale exit switch during a round can have spoiled: only the routes checked
    /// in that round, and only when it switched.
    static func spoiled(_ tag: String, checked: [String: ExitRoute], switched: Bool) -> Set<String> {
        guard switched else { return [] }
        return Set(checked.compactMap { $0.value.tag == tag ? $0.key : nil })
    }

    mutating func clear(tag: String, engine: Int) {
        guard self.engine == engine else { return }
        for (id, route) in routes where route.tag == tag {
            answers[id] = nil
            failed[id] = nil
        }
    }

    /// Drop [ids]' answers that a Tailscale exit switch may have spoiled, keeping their try for another check.
    mutating func spoil(_ ids: Set<String>, engine: Int) {
        guard self.engine == engine else { return }
        let kept = ids.filter { routes[$0] != nil }
        guard !kept.isEmpty else { return }
        for id in kept {
            answers[id] = nil
            failed[id] = nil
        }
        if attempts > 0 { attempts -= 1 }
    }

    /// The address in [id], or how far its check is; [checking] while a round runs. A failed first attempt is said at
    /// once, but only as final once no attempts remain.
    func line(_ id: String, checking: Bool = false) -> String? {
        guard routes[id] != nil, !offline.contains(id) else { return nil }
        if let answer = answers[id] { return answer }
        guard checking || !exhausted else { return "Couldn't check this exit's address" }
        return failed[id] == nil ? "Checking the exit…" : "No answer through this exit yet"
    }
}
