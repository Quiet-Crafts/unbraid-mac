import Foundation

/// The setup alone says which account runs. Even that account keeps its place in the list
/// until the next switch, so rolling back the setup never needs a second write.
nonisolated struct TsAccounts: Codable, Sendable {
    var entries: [TsAccount] = []
    /// The account to return to. "*" means none was selected.
    var adding: String?

    /// A saved node, key or device name still belongs to this Mac, also with Reach your tailnet off. So does a NetBird
    /// sign-in that nothing uses now.
    func keepsSetup(held: Bool, home: Home, name: String? = nil) -> Bool {
        keepsTailscale(held: held, home: home, name: name) || home.netbirdReady
    }

    private func keepsTailscale(held: Bool, home: Home, name: String?) -> Bool {
        held || !entries.isEmpty || home.tsEnrolled != nil || home.tsAuthKey != nil || name != nil
    }

    /// Signing out of the last provider, with nothing left to route through: the VPN stops first, also when a NetBird
    /// sign-in stays (its engine would stop anyway, as a failure). The extension's copy goes only when nothing stays.
    func lastSignOut(held: Bool, home: Home, name: String? = nil) -> (stops: Bool, erases: Bool) {
        let stops = !keepsTailscale(held: held, home: home, name: name)
        return (stops, stops && !home.netbirdReady)
    }

    enum Recovery: Equatable { case wait, finish, undo(String) }

    /// [erasing]: the account in use was cancelled, and only its erase was still to come.
    func recovery(current: TsAccount?, on: Bool, status: String?, erasing: Bool = false) -> Recovery {
        guard let adding else { return .finish }
        // The list goes to disk first. A quit may have left the old setup in place.
        if current?.id == adding || current == nil {
            guard let last = entries.last, !last.known, last.id != adding else { return .finish }
            return .undo(last.id)
        }
        if erasing, let current { return .undo(current.id) }
        if on && status == nil { return .wait }
        guard let current, !current.known, !TsAccount.signedIn(status) else { return .finish }
        return .undo(current.id)
    }

    mutating func clearLabel(_ id: String, home: Home) {
        guard let i = entries.firstIndex(where: { $0.id == id }) else { return }
        entries[i].login = ""
        entries[i].network = ""
        entries[i].expired = false
        entries[i].home = home.withoutNetbird()
        entries[i].home.wg = nil
        entries[i].home.pauseOnWifi = nil
    }

    mutating func put(_ account: TsAccount) {
        let account = account.withoutNetbird()
        if let i = entries.firstIndex(where: { $0.id == account.id }) { entries[i] = account }
        else { entries.append(account) }
    }

    /// Keep both versions readable until the setup's rename reaches disk. `use` holds the live choices of `used`.
    mutating func stageProfileRename(_ old: String, to name: String) -> Bool {
        var changed = editProfile(name, to: nil)
        for i in entries.indices {
            let saved = entries[i].profiles[old]
            let use = entries[i].used == old ? entries[i].use ?? saved : saved
            if let use {
                entries[i].profiles[name] = use
                changed = true
            }
        }
        return changed
    }

    mutating func editProfile(_ old: String, to name: String?) -> Bool {
        var changed = false
        for i in entries.indices {
            if let use = entries[i].profiles.removeValue(forKey: old) {
                if let name { entries[i].profiles[name] = use }
                changed = true
            }
            if entries[i].used == old {
                entries[i].used = name
                if name == nil { entries[i].use = nil }
                changed = true
            }
        }
        return changed
    }

    func duplicate(of account: TsAccount) -> TsAccount? {
        guard !account.login.isEmpty, !account.network.isEmpty else { return nil }
        return entries.first {
            $0.id != account.id && $0.login == account.login && $0.network == account.network &&
            TsLogin.sameServer($0.home.tsControlUrl, account.home.tsControlUrl)
        }
    }
}

nonisolated struct TsAccount: Codable, Identifiable, Sendable {
    var id: String
    var login = ""
    var network = ""
    var expired = false
    /// Signed in, and waiting for the administrator of its network to approve this Mac.
    var pending: Bool?
    var home = Home(tailscale: true)
    var localTailscaleName: String?
    var exits: [Route] = []
    var positions: [Int] = []
    /// What went through its exit routes: in the choices in use then, of profile `used`, and in every saved profile.
    var use: Use?
    var used: String?
    var profiles: [String: Use] = [:]

    func withoutNetbird() -> TsAccount {
        var account = self
        account.home = home.withoutNetbird()
        for i in account.exits.indices {
            account.exits[i].nbExit = nil
            account.exits[i].nbName = nil
        }
        return account
    }

    /// Whether there is anything to come back to: a sign-in that was never finished is no account.
    var known: Bool { !login.isEmpty || home.tsEnrolled != nil || home.tsAuthKey != nil || pending == true }

    /// The sign-in is done, though a network's administrator may still have to approve this Mac, which can take days.
    static func signedIn(_ status: String?) -> Bool { status == "Running" || status == "NeedsMachineAuth" }

    /// What to give back to the choices in use now. They may be another profile's than when the account was set aside.
    func use(in setup: Setup) -> Use? {
        if let profile = setup.profile, profile != used, let own = profiles[profile] { return own }
        guard let used, used != setup.profile, setup.profiles.contains(where: { $0.name == used }) else { return use }
        return nil
    }

    var label: String { login.isEmpty || network.isEmpty ? "Tailscale account" : "\(login) · \(network)" }

    /// Keep a new default while the fallback still exists. Always respect Block.
    struct Use: Codable, Sendable {
        var previous: String?
        var fallback: String
        var apps, sites: [String: String]

        init(_ p: Profile, exits: Set<String>, fallback: String) {
            previous = exits.contains(p.defaultRoute) ? p.defaultRoute : nil
            self.fallback = fallback
            apps = p.apps.filter { exits.contains($0.value) }
            sites = p.sites.filter { exits.contains($0.value) }
        }

        func restore(_ p: inout Profile, available: Set<String>, routes: Set<String>) {
            if let previous, available.contains(previous), p.defaultRoute != BLOCK,
               p.defaultRoute == fallback || (fallback != DIRECT && !routes.contains(fallback)) { p.defaultRoute = previous }
            p.apps.merge(apps.filter { available.contains($0.value) }) { chosen, _ in chosen }
            p.sites.merge(sites.filter { available.contains($0.value) }) { chosen, _ in chosen }
        }
    }
}

nonisolated extension Setup {
    var currentTsID: String? {
        if let id = home.tsAccount { return id }
        return tailscaleConfigured || home.tsEnrolled != nil || home.tsAuthKey != nil || home.tsMethod != nil ? "" : nil
    }

    mutating func useAccount(_ next: TsAccount, settingAside current: inout TsAccount) {
        current.id = home.tsAccount ?? ""
        current.home = home
        current.home.wg = nil
        current.home.pauseOnWifi = nil
        current.localTailscaleName = localTailscaleName
        current.exits = routes.filter { $0.tsExit != nil }
        current.positions = routes.indices.filter { routes[$0].tsExit != nil }
        current = current.withoutNetbird()
        let gone = Set(current.exits.map(\.id))
        let before = Profile(name: "", defaultRoute: defaultRoute, apps: apps, sites: sites)
        let savedProfiles = saved
        dropTailscale()
        let fallback = nextDefault
        current.use = .init(before, exits: gone, fallback: fallback)
        current.used = profile
        current.profiles = [:]
        for (i, p) in savedProfiles.enumerated() {
            current.profiles[p.name] = .init(p, exits: gone, fallback: fallback)
            if gone.contains(p.defaultRoute) { profiles[i].defaultRoute = fallback }
        }

        let h = next.home
        home.tailscale = h.tailscale
        home.tsAccount = next.id.isEmpty ? nil : next.id
        home.tsAuthKey = h.tsAuthKey; home.tsEnrolled = h.tsEnrolled; home.tsMethod = h.tsMethod
        home.tsControlUrl = h.tsControlUrl; home.tsSuffix = h.tsSuffix; home.tsSuffixConfirmed = h.tsSuffixConfirmed
        home.subnets = h.subnets; home.tsDns = h.tsDns
        localTailscaleName = next.localTailscaleName
        var restored: Set<String> = []
        for (index, exit) in next.withoutNetbird().exits.enumerated() where exit.tsExit != nil && route(exit.id) == nil {
            let at = next.positions.indices.contains(index) ? next.positions[index] : routes.count
            routes.insert(exit, at: min(max(0, at), routes.count))
            restored.insert(exit.id)
        }
        let existing = Set(routes.map(\.id))
        var live = Profile(name: "", defaultRoute: defaultRoute, apps: apps, sites: sites)
        next.use(in: self)?.restore(&live, available: restored, routes: existing)
        (defaultRoute, apps, sites) = (live.defaultRoute, live.apps, live.sites)
        for i in profiles.indices {
            let use = next.profiles[profiles[i].name]
            use?.restore(&profiles[i], available: restored, routes: existing)
        }
    }
}

nonisolated extension TsAccounts {
    struct Change: Sendable {
        let previous: TsAccount?
        let next: TsAccount
        let before: Setup
        let after: Setup

        func rollback(_ setup: inout Setup) {
            guard setup.currentTsID == next.id else { return }
            if setup == after { setup = before; return }
            var discarded = next
            setup.useAccount(previous ?? TsAccount(id: "", home: before.home, localTailscaleName: before.localTailscaleName),
                             settingAside: &discarded)
        }
    }

    mutating func prepare(_ next: TsAccount, in setup: Setup, current: TsAccount?) -> Change {
        let next = next.withoutNetbird()
        var old = current ?? TsAccount(id: ""), after = setup
        after.useAccount(next, settingAside: &old)
        if current != nil {
            if old.known { put(old) } else { entries.removeAll { $0.id == old.id } }
        }
        put(next)
        return Change(previous: current == nil ? nil : old, next: next, before: setup, after: after)
    }
}
