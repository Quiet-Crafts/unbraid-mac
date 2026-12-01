import Foundation

@MainActor
enum TailscaleServerChange {
    enum Outcome { case applied, refused, superseded }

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

// Setup edits for signing out and removing routes: what goes and what stays when one provider, Tailscale, or everything
// is signed out, or a route or saved server is removed.

nonisolated extension Setup {
    /// Whether there is anything to route through: a signed-in provider, an imported route or saved server, Tailscale,
    /// or the Home WireGuard. Without, the first-run screen shows; the setup itself stays.
    func hasExit(signedIn: Bool) -> Bool {
        signedIn || routes.contains(where: \.imported) || !servers.isEmpty || home.tailscale || home.wg != nil
    }

    /// Tailscale is set up (on for the home network, or with an exit route, used or not), so this Mac may have a node in
    /// a tailnet. Unlike `tailscale`, which decides whether the engine runs it now.
    var tailscaleConfigured: Bool { home.tailscale || routes.contains { $0.tsExit != nil } }

    /// A change of control server is refused while a Tailscale exit route exists: the new server's tailnet has no node
    /// for it, so its apps would leave without the VPN. A saved profile's routes are this setup's own (`tidyProfiles`),
    /// so an exit route a profile uses is one of these. Signing out is the explicit way to drop them.
    func refusesTailscaleServerChange(to url: String?) -> Bool {
        guard !TsLogin.sameServer(home.tsControlUrl, url) else { return false }
        return routes.contains { $0.tsExit != nil }
    }

    /// Applies credentials to the setup after logout, unless an exit route now prevents the server change.
    mutating func applyTailscaleCredentials(url: String?, key: String?, pastedKey: Bool) -> Bool {
        guard !refusesTailscaleServerChange(to: url) else { return false }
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

    /// Tailscale's sign-out: its exit routes go (their apps follow the default), with its auth key. Everything else stays.
    mutating func dropTailscale() {
        let gone = Set(routes.filter { $0.tsExit != nil }.map(\.id))
        routes.removeAll { gone.contains($0.id) }
        home.tailscale = false
        home.tsAuthKey = nil
        home.tsEnrolled = nil
        home.tsMethod = nil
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
        let gone = Set(routes.filter { $0.own == id }.map(\.id))
        servers.removeAll { $0.id == id }
        routes.removeAll { gone.contains($0.id) }
        if gone.contains(defaultRoute) { defaultRoute = nextDefault }
        apps = apps.filter { !gone.contains($0.value) }
    }

    /// Use Tailscale Only: Tailscale for the home network; without a provider account, provider routes go.
    mutating func useTailscaleOnly(noProviders: Bool) {
        if noProviders { routes.removeAll { !$0.imported } }
        home.tailscale = true
        if route(defaultRoute) == nil { defaultRoute = nextDefault }
        apps = apps.filter { $0.value == DIRECT || $0.value == BLOCK || route($0.value) != nil }
    }
}
