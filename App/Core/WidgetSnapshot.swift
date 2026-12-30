import Foundation

private typealias AppRoute = Route

// What the widgets show, built from the connection and the setup (the routes the tunnel runs while connected).

/// The desktop widget's Pause asks here first, because a pause drops every open connection. Only a VPN that is on can be
/// asked about, and the question goes away by itself when the VPN stops being on.
nonisolated struct PauseQuestion: Equatable {
    static let minutes = 15
    static let title = "Pause for \(minutes) minutes?"
    static let text = "While paused, apps use your normal connection. Open connections drop now, and again when the VPN resumes."
    private(set) var open = false

    mutating func ask(on: Bool) { open = on }
    mutating func follow(on: Bool) { if !on { open = false } }
    /// Answered: true when the VPN is to pause now.
    mutating func answer(pause: Bool, on: Bool) -> Bool { defer { open = false }; return open && pause && on }
}

extension Snapshot {
    static func widgetSetupIsReady(phase: Phase, settingsHeld: Bool, wipePending: Bool,
                                   standIn: RunState.StandIn, hasRouting: Bool, storedSetupReady: Bool) -> Bool {
        guard !settingsHeld, !wipePending else { return false }
        switch phase {
        case .on: return standIn == .none && hasRouting
        case .off, .paused: return storedSetupReady
        case .connecting: return false
        }
    }

    /// What the widgets show. While connected, the routes are the ones the tunnel runs, not the edited setup: a change
    /// the engine refused (the previous configuration kept running) must not look applied. Off, paused or connecting,
    /// the edited setup is what Connect or Resume will run, and no route's health is known.
    /// `silent` and `blocked`: routes not answering and routes with no usable tunnel; `answering`: routes whose last
    /// check was answered; `tsState`: Tailscale's own state.
    static func make(phase: Phase, since: Date?, pausedUntil: Date?, failed: Bool, edited: Setup, running: Setup?,
                     exits: Int, week: [Day], profileGeneration: String? = nil, protection: Bool? = nil,
                     silent: [String] = [], answering: Set<String> = [], blocked: Set<String> = [], tsState: String? = nil,
                     tsExit: (used: String?, nodes: [RouteHealth.ExitDevice])? = nil, tsListed: Bool = false, settingsHeld: Bool = false,
                     appsOffline: Bool = false, savedSetupReady: Bool = false, netbird: NbStatus? = nil,
                     netbirdSupported: Bool = Setup.netbirdSupported) -> Snapshot {
        let s = phase == .on ? running ?? edited : edited
        let knowsRoutes = phase != .on || running != nil
        let counts = Dictionary(grouping: s.apps.values, by: { $0 }).mapValues(\.count)
        let sites = Dictionary(grouping: Sites.applied(s).values, by: { $0 }).mapValues(\.count)
        let down = blocked.union(silent)
        // A route through a Tailscale exit node is only as well as Tailscale: not working while it is stopped or
        // waits for a sign-in or an approval, unknown while it hasn't said or is starting.
        let ts: Bool? = switch TailscaleStatus(tsState) {
        case .connected: true
        case .signInNeeded, .awaitingApproval, .stopped: false
        case .starting, .unknown, nil: nil
        }
        // Working only on evidence: a check answered, or Tailscale saying it runs. A route not checked (an own server
        // with its check off) or not checked yet (right after connecting, a wake or a network change) is not known.
        // With the device list (`tsExit`), a route works only while its device is the exit in use and online, and fails
        // while it is offline or no longer in the tailnet.
        func ok(_ route: AppRoute) -> Bool? {
            guard phase == .on else { return nil }
            if down.contains(route.id) { return false }
            if let exit = route.nbExit { return RouteHealth.netbirdExitWorks(exit, status: netbird) }
            guard let exit = route.tsExit else { return answering.contains(route.id) ? true : nil }
            guard ts == true, let tsExit else { return ts }
            // The route's page says so too: its apps have no internet while the device is gone from the tailnet.
            if case .gone = RouteHealth.exitTrouble(ip: exit, name: nil, status: .connected, nodes: tsExit.nodes, listed: tsListed) { return false }
            return RouteHealth.exitWorks(ip: exit, used: tsExit.used, nodes: tsExit.nodes)
        }
        let visibleSetup: Setup?
        if settingsHeld || !savedSetupReady || phase == .connecting { visibleSetup = nil }
        else if phase == .on { visibleSetup = running }
        else { visibleSetup = edited.pendingSwitch == nil ? edited : nil }
        // Existing profile commands target the edited list even when the status cannot name the active profile.
        let active = s.activeRoutes
        var result = Snapshot(
            phase: phase, since: since, pausedUntil: pausedUntil, exits: exits,
            routes: active.map { route in
                let label = savedRoute(route, netbirdSupported: netbirdSupported)
                let code = route.nbExit != nil && !netbirdSupported ? "··" : route.imported ? route.code : label.country ?? "··"
                return Route(id: route.id, name: label.widgetName, code: code,
                             hue: route.hue, apps: counts[route.id] ?? 0, isDefault: route.id == s.defaultRoute,
                             country: label.country, sites: sites[route.id], ok: ok(route),
                             via: knowsRoutes && route.viaMark ? true : nil)
            },
            direct: counts[DIRECT] ?? 0, blocked: counts[BLOCK] ?? 0, directSites: sites[DIRECT], blockedSites: sites[BLOCK], week: week,
            failed: failed ? true : nil, defaultRoute: s.defaultRoute == DIRECT ? DIRECT : nil,
            profiles: edited.profiles.map(\.name), profile: visibleSetup?.profile, profileGeneration: profileGeneration, protected: protection,
            tailscale: tailscale(s, on: phase == .on && TailscaleStatus(tsState) == .connected),
            netbird: netbirdSupported && s.netbird ? (phase == .on && netbird?.running == true ? "NetBird on" : "NetBird off") : nil,
            held: settingsHeld ? true : nil, appsOffline: settingsHeld && appsOffline ? true : nil)
        if let scope = visibleSetup, result.savedRouteSlots > 0 {
            let saved = savedRoutes(scope, excluding: Set(active.map(\.id)), cap: result.savedRouteSlots, netbirdSupported: netbirdSupported)
            if !saved.isEmpty { result.savedRoutes = SavedRoutes(rows: saved) }
        }
        return result
    }

    private static func savedRoutes(_ scope: Setup, excluding active: Set<String>, cap: Int, netbirdSupported: Bool) -> [SavedRoute] {
        let assigned = Set(scope.apps.values).union(scope.sites.values).union([scope.defaultRoute])
        // The Mac shares its route list across profiles. An unused route is available here unless another profile
        // assigns it. An entry named by a Via is offered with its exit only when the two-tunnel route can run.
        let referenced = scope.profiles.lazy.filter { $0.name != scope.profile }.reduce(into: assigned) { ids, profile in
            ids.insert(profile.defaultRoute)
            ids.formUnion(profile.apps.values)
            ids.formUnion(profile.sites.values)
        }
        let viaEntries = Set(scope.routes.compactMap(\.via))
        let unused = scope.routes.lazy.map(\.id).filter { !referenced.contains($0) && !viaEntries.contains($0) }
        let available = assigned.union(unused)
        let entries = scope.routes.compactMap { route in
            available.contains(route.id) && !route.viaNative && scope.viaProblem(route) == nil ? route.via : nil
        }
        let offered = available.union(entries)
        var seen = active.union([DIRECT, BLOCK])
        var rows: [SavedRoute] = []
        for route in scope.routes where (scope.profiles.isEmpty || offered.contains(route.id)) && seen.insert(route.id).inserted {
            rows.append(savedRoute(route, netbirdSupported: netbirdSupported))
            if rows.count == cap { break }
        }
        return rows
    }

    private static func savedRoute(_ route: AppRoute, netbirdSupported: Bool) -> SavedRoute {
        let knownSource = (route.nbExit == nil || netbirdSupported) && (route.imported || Providers.get(route.loc.provider) != nil)
        let source = knownSource ? RouteSource(rawValue: route.source) ?? .vpn : .vpn
        let country = route.imported ? nil : publicCountryCode(route.loc.countryCode)
        return SavedRoute(source: source, hue: route.hue, country: country, via: route.viaMark ? true : nil)
    }

    /// "Tailscale on" or "Headscale off": Headscale for a self-hosted control server, as the Android widget names it; on
    /// only while Tailscale itself says it runs. Nil when Tailscale isn't set up (neither home access through it nor an
    /// exit node).
    static func tailscale(_ s: Setup, on: Bool) -> String? {
        s.tailscale ? "\(Compiler.officialTs(s.home) ? "Tailscale" : "Headscale") \(on ? "on" : "off")" : nil
    }
}

/// An open-URL request can only select a page. An uncertain cold launch may wait for trusted state once.
nonisolated enum WidgetRouteNavigation {
    enum Readiness: Equatable { case waiting, running, inactive, blocked }

    static func readiness(phase: Snapshot.Phase, status: Lifecycle.Status?, standIn: RunState.StandIn,
                          storedSetupReady: Bool, confirmedRunning: Bool, runningMatches: Bool,
                          confirmedPause: Bool) -> Readiness {
        guard let status else { return .waiting }
        switch (phase, status) {
        case (.on, .connected):
            return standIn == .none && confirmedRunning && runningMatches ? .running : .blocked
        case (.off, .stopped), (.paused, .stopped):
            return storedSetupReady && standIn == .none ? .inactive : .blocked
        case (.paused, .connected):
            return storedSetupReady && confirmedPause && standIn == .pause ? .inactive : .blocked
        case (.off, .connected), (.off, .connecting), (.connecting, .connected), (.connecting, .connecting):
            return standIn == .none ? .waiting : .blocked
        default:
            return .blocked
        }
    }

    enum Outcome: Equatable { case wait, discard, show(Snapshot.WidgetDestination) }

    struct Request: Equatable {
        let target: Snapshot.WidgetDestination
        let generation: String
        let arrival = UUID()
        let deadline: ContinuousClock.Instant
        let mayWait: Bool

        func resolve(now: ContinuousClock.Instant, generation: String, readiness: Readiness,
                     busy: Bool, routes: [String]) -> Outcome {
            guard now < deadline, !busy, !generation.isEmpty, generation == self.generation else { return .discard }
            if case .route(let id) = target, !routes.contains(id) { return .discard }
            switch readiness {
            case .blocked: return .discard
            case .waiting: return mayWait ? .wait : .discard
            case .running: return .show(target)
            case .inactive: return target == .allApps ? .show(target) : .discard
            }
        }
    }
}
