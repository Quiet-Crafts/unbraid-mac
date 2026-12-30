import Foundation

@MainActor
enum TailscaleServerChange {
    enum Outcome { case applied, refused, superseded, identityUnavailable }

    enum IdentityErase {
        case erased, refused, unavailable

        init(reply: [String: String]?) {
            switch reply?["result"] {
            case "ok": self = .erased
            case "refused": self = .refused
            default: self = .unavailable
            }
        }
    }

    /// Nil asks the caller to use the normal reset after releasing the engine lock.
    static func whileUnused(phase: () -> Snapshot.Phase, usesTailscale: () -> Bool?, isCurrent: () -> Bool,
                            refuses: () -> Bool, erase: () async -> IdentityErase, apply: () -> Bool) async -> Outcome? {
        guard phase() != .paused else { return .superseded }
        guard phase() == .on, usesTailscale() == false else { return nil }
        guard isCurrent() else { return .superseded }
        guard !refuses() else { return .refused }
        let result = await erase()
        guard phase() != .paused else { return .superseded }
        guard phase() == .on, usesTailscale() == false else { return nil }
        guard isCurrent() else { return .superseded }
        guard !refuses() else { return .refused }
        switch result {
        case .unavailable: return nil
        case .refused: return .identityUnavailable
        case .erased: return apply() ? .applied : .superseded
        }
    }

    static func afterLogout(isCurrent: () -> Bool, refuses: () -> Bool, stop: () async -> Void,
                            apply: () -> Bool, reconnect: (() async -> Void)?) async -> Outcome {
        guard isCurrent() else { return .superseded }
        guard !refuses() else { return .refused }
        await stop()
        guard isCurrent() else { return .superseded }
        guard apply() else {
            await reconnect?()
            return .refused
        }
        return .applied
    }
}

/// Signing out of Tailscale with the VPN left on: the engine restarts without the account (the tunnel stays up), and then
/// the extension erases the identity between engine changes, once neither the running nor the sealed configuration uses it.
@MainActor
enum TailscaleSignOut {
    /// [needsStop]: not erased this way; the caller stops the VPN to erase, as it does when nothing is left to run.
    enum Outcome { case erased, needsStop, superseded }

    /// Whether the VPN can go on without Tailscale: it is on, and [rest], the setup after the sign-out, still has something
    /// to route through.
    static func keepsVPN(phase: Snapshot.Phase, rest: Setup, signedIn: Bool) -> Bool {
        phase == .on && rest.hasExit(signedIn: signedIn)
    }

    /// Asks until the identity is erased or the time is up ([expired]). [mayWait]: the VPN is still on, and Tailscale wasn't set up
    /// again meanwhile.
    static func whileOn(expired: () -> Bool, isCurrent: () -> Bool, mayWait: () -> Bool,
                        attempt: () async -> TailscaleServerChange.Outcome?, pause: () async -> Void) async -> Outcome {
        while !expired() {
            guard isCurrent() else { return .superseded }
            guard mayWait() else { return .needsStop }
            if await attempt() == .applied { return .erased }
            await pause()
        }
        return isCurrent() ? .needsStop : .superseded
    }
}

// Setup edits for signing out and removing routes: what goes and what stays when one provider, Tailscale, or everything
// is signed out, or a route or saved server is removed.

nonisolated extension Setup {
    /// Whether there is anything to route through: a signed-in provider, an imported route or saved server, Tailscale,
    /// NetBird, or the Home WireGuard. Without, the first-run screen shows; the setup itself stays.
    func hasExit(signedIn: Bool) -> Bool {
        signedIn || routes.contains(where: \.imported) || !servers.isEmpty || home.tailscale || netbird || home.wg != nil
    }

    /// Tailscale is set up (on for the home network, or with an exit route, used or not), so this Mac may have a node in
    /// a tailnet. Unlike `tailscale`, which decides whether the engine runs it now.
    var tailscaleConfigured: Bool { home.tailscale || routes.contains { $0.tsExit != nil } }

    /// A change of control server is refused while a Tailscale exit route exists: the new server's tailnet has no node
    /// for it, so its apps would leave without the VPN. A saved profile's routes are this setup's own (`tidyProfiles`),
    /// so an exit route a profile uses is one of these. Signing out is the explicit way to drop them.
    /// With no server chosen, no node and no key (a backup leaves all three out), the exits needn't be Tailscale's own: the first
    /// choice keeps them.
    func refusesTailscaleServerChange(to url: String?) -> Bool {
        guard !TsLogin.sameServer(home.tsControlUrl, url), home.tsControlUrl != nil || home.tsEnrolled != nil || home.tsMethod != nil
            || home.tsAuthKey != nil else { return false }
        return routes.contains { $0.tsExit != nil }
    }

    /// Applies credentials to the setup after logout, unless an exit route now prevents the server change.
    mutating func applyTailscaleCredentials(url: String?, key: String?, pastedKey: Bool) -> Bool {
        guard !refusesTailscaleServerChange(to: url) else { return false }
        // The device name belongs to the identity on its server: any accepted change to a different server gets a
        // new name. A refused change, or an equivalent server, keeps it.
        let serverChanged = !TsLogin.sameServer(home.tsControlUrl, url)
        if serverChanged { localTailscaleName = nil }
        if serverChanged || pastedKey { home.tsDns = nil }
        if home.tsSuffix != nil { home.tsSuffixConfirmed = false }
        home.tsSuffix = nil
        home.tsAuthKey = key
        home.tsControlUrl = url
        home.tsEnrolled = nil
        home.tsMethod = nil
        if pastedKey, !tailscale { home.tailscale = true }
        return true
    }

    /// What the Control Server sheet says while a change is refused.
    static let refusedServerChange = "Remove this server’s exit routes first, or sign out of Tailscale."
    static let serverChangeNeedsVPNOff = "Turn unbraid off, then save the Tailscale server again."

    /// Tailscale's sign-out: its exit routes go (their apps follow the default), with its auth key. Everything else stays.
    mutating func dropTailscale() {
        let gone = Set(routes.filter { $0.tsExit != nil }.map(\.id))
        routes.removeAll { gone.contains($0.id) }
        home.tailscale = false
        home.tsAccount = nil
        home.tsAuthKey = nil
        home.tsDns = nil
        home.tsEnrolled = nil
        home.tsMethod = nil
        localTailscaleName = nil
        if gone.contains(defaultRoute) { defaultRoute = nextDefault }
        apps = apps.filter { !gone.contains($0.value) }
    }

    // Removing routes. Websites on a removed route follow their apps again wherever routes go (see `routes`).

    /// One route goes (never the last while it is the default); its apps follow the default.
    mutating func removeRoute(_ id: String) {
        guard routes.count > 1 || defaultRoute != id else { return }
        routes.removeAll { $0.id == id }
        if defaultRoute == id { defaultRoute = nextDefault }
        apps = apps.filter { $0.value != id }
    }

    /// The default after the default route went: the first route left, never a proxy on this Mac still waiting for
    /// its app (it would carry nothing), else Direct.
    var nextDefault: String { routes.first { !asksProxyApp($0.id) }?.id ?? DIRECT }

    /// A saved server goes with the routes using it; their apps follow the default.
    mutating func removeServer(_ id: String) {
        for i in routes.indices where routes[i].meshExit && routes[i].own == id { routes[i].own = nil }
        let gone = Set(routes.filter { $0.own == id }.map(\.id))
        servers.removeAll { $0.id == id }
        routes.removeAll { gone.contains($0.id) }
        if gone.contains(defaultRoute) { defaultRoute = nextDefault }
        apps = apps.filter { !gone.contains($0.value) }
    }

    // What the removal confirmations say.

    /// The routes that stay but go through one of [gone]: blocked after it until their Via is changed.
    private func through(_ gone: Set<String>, _ entry: String) -> String? {
        let names = routes.filter { $0.via.map(gone.contains) == true && !gone.contains($0.id) }.map { label($0.id) }
        return names.isEmpty ? nil
            : "\(names.joined(separator: ", ")) \(names.count == 1 ? "goes" : "go") through \(entry) and will be blocked until you change Via."
    }

    /// The website rules on [gone] in every profile, the one in use counted once.
    func removedSiteCount(_ gone: Set<String>) -> Int {
        ([sites] + profiles.filter { $0.name != profile }.map(\.sites)).reduce(0) { $0 + $1.values.filter(gone.contains).count }
    }

    /// The other profiles whose default goes with [gone], and what each has in [left], as it will be saved.
    func otherDefaults(_ gone: Set<String>, left: Setup) -> String? {
        var left = left
        left.tidyProfiles()
        var names: [String: [String]] = [:], order: [String] = []
        for p in profiles where p.name != profile && gone.contains(p.defaultRoute) {
            guard let next = left.profiles.first(where: { $0.name == p.name })?.defaultRoute, next != p.defaultRoute else { continue }
            if names[next] == nil { order.append(next) }
            names[next, default: []].append(p.name)
        }
        let said = order.map { "In \(names[$0]!.joined(separator: ", ")), the default route becomes \(left.label($0))." }
        return said.isEmpty ? nil : said.joined(separator: " ")
    }

    /// Removing route [id], which [n] apps use. The default is handed on as the removal will (`nextDefault`).
    func routeRemovalText(_ id: String, apps n: Int) -> String {
        let used = saved.filter { $0.defaultRoute == id || $0.apps.values.contains(id) }.map(\.name)
        var left = self
        left.removeRoute(id)
        let apps = n == 0 ? "No apps use this route." : "\(n) app\(n == 1 ? " goes" : "s go") back to the default route (\(label(left.defaultRoute)))."
        return [through([id], "this route"), apps, otherDefaults([id], left: left), SiteEdits.losing(removedSiteCount([id])),
                used.isEmpty ? nil : "Used by profiles: \(used.joined(separator: ", ")).", "This can't be undone."]
            .compactMap { $0 }.joined(separator: " ")
    }

    func serverRemovalText(_ id: String) -> String {
        let used = routes.filter { $0.own == id }
        if used.isEmpty { return "It isn't used by any route." }
        var left = self
        left.removeServer(id)
        return removalText(Set(used.filter { !$0.meshExit }.map(\.id)), name: servers.first { $0.id == id }?.name ?? "", left: left)
    }

    func proxyRemovalText(_ item: String) -> String {
        var left = self
        left.removeProxy(item)
        return removalText(Set(proxyRoutes(item).map(\.id)), name: proxyServers.first { $0.item == item }?.name ?? "", left: left)
    }

    /// Removing a server with its routes [gone]. When one is the default, the apps that follow it move: said first.
    private func removalText(_ gone: Set<String>, name: String, left: Setup) -> String {
        var what = "Its routes are removed. Their apps follow the default route."
        if let current = route(defaultRoute), gone.contains(current.id) {
            what = "\(current.name) is your default route. Everything that follows the default will "
                + (left.route(left.defaultRoute).map { "use \($0.name)." } ?? "go Direct.") + " The routes using \(name) are removed too, and apps set to them follow the default."
        }
        return [through(gone, "it"), what, otherDefaults(gone, left: left), SiteEdits.losing(removedSiteCount(gone))].compactMap { $0 }.joined(separator: " ")
    }

    /// Use Tailscale Only: Tailscale for the home network; without a provider account, provider routes go.
    mutating func useTailscaleOnly(noProviders: Bool) {
        if noProviders { routes.removeAll { !$0.imported } }
        home.tailscale = true
        if route(defaultRoute) == nil { defaultRoute = nextDefault }
        apps = apps.filter { $0.value == DIRECT || $0.value == BLOCK || route($0.value) != nil }
    }
}
