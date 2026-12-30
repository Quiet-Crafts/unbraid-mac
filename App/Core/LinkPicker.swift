import Foundation

/// Chooses the tunnel each active route runs.
nonisolated enum LinkPicker {
    enum Blocked: Equatable, Sendable {
        case signedOut(String), refused(String, String), removed(String), unreachable(String), noLongerOffered(String), noLongerOfferedInGroup(String), clash, waiting
        /// Restored from a backup saved without keys (`Route.keyless`): refused, never retried, until its config is back.
        case keyLeftOut
        case nativeEntryRemoved(server: String, message: String)
        /// A second Tailscale exit route on another node: only an edit changes it.
        case otherExit(String)

        var needsSignIn: Bool {
            switch self {
            case .signedOut, .refused, .removed: true
            default: false
            }
        }

        var text: String {
            switch self {
            case .signedOut: "signed out"
            case .refused(let provider, _): "\(provider) refused this Mac. Sign in again"
            case .removed(let provider): "\(provider) no longer has this Mac. Sign in again."
            case .unreachable(let message): message
            case .noLongerOffered(let server): "\(server) is no longer offered. Pick another server"
            case .noLongerOfferedInGroup(let server): "\(server) is no longer offered in this server group. Pick another server"
            case .clash: Compiler.clashMessage
            case .waiting: "waiting for a server"
            case .nativeEntryRemoved(_, let message): message
            case .keyLeftOut: "needs its config again"
            case .otherExit(let message): message
            }
        }
    }

    struct Result {
        var links: [String: Link]
        var remember: [String: Link]
        var blocked: [String: Blocked]
    }

    /// A confirmed removal survives outages until the location or account changes, or the connection ends.
    struct RemovedPins: Sendable {
        private struct Entry: Sendable {
            var location: Location
            var reason: Blocked
            var account: String?
        }
        private var entries: [String: Entry] = [:]

        mutating func update(_ setup: Setup, accounts: [String: String]) {
            entries = entries.filter { id, entry in
                guard let route = setup.route(id), !route.imported else { return false }
                return route.loc == entry.location && accounts[entry.location.provider] == entry.account
            }
        }

        mutating func remember(_ blocked: [String: Blocked], setup: Setup, accounts: [String: String]) {
            for (id, reason) in blocked {
                guard let route = setup.route(id) else { continue }
                let source: Route
                let removal: Blocked
                switch reason {
                case .noLongerOffered, .noLongerOfferedInGroup:
                    source = route
                    removal = reason
                case .nativeEntryRemoved(let server, _):
                    guard route.viaNative, let entry = route.via.flatMap(setup.route) else { continue }
                    source = entry
                    removal = .noLongerOffered(server)
                default: continue
                }
                guard !source.imported, source.loc.pinned != nil else { continue }
                entries[source.id] = Entry(location: source.loc, reason: removal, account: accounts[source.loc.provider])
            }
        }

        mutating func forget(_ provider: String) {
            entries = entries.filter { $0.value.location.provider != provider }
        }

        func reason(for route: Route) -> Blocked? {
            guard !route.imported, route.loc.pinned != nil else { return nil }
            return entries.values.first { pinKey($0.location) == pinKey(route.loc) }?.reason
        }

        func nativeEntryReason(for route: Route, in setup: Setup) -> Blocked? {
            guard route.viaNative, let entry = route.via.flatMap(setup.route),
                  let reason = reason(for: entry) else { return nil }
            let server: String
            switch reason {
            case .noLongerOffered(let s), .noLongerOfferedInGroup(let s): server = s
            default: return nil
            }
            return LinkPicker.nativeEntryRemoved(route, entry: entry, server: server)
        }

        private func appliedRemoval(for route: Route, in input: Compiler.Input, includingNordPins: Bool) -> Blocked? {
            guard !input.blocked.contains(route.id), let link = input.links[route.id] else { return nil }
            if includingNordPins, route.loc.provider == "nord", let removal = reason(for: route) { return removal }
            return LinkPicker.hopped(link) ? nativeEntryReason(for: route, in: input.setup) : nil
        }

        func hasAppliedRemovedNativeEntry(in input: Compiler.Input?) -> Bool {
            appliedRemovedPins(in: input, includingNordPins: false)
        }

        func appliedRemovedPins(in input: Compiler.Input?, includingNordPins: Bool = true) -> Bool {
            guard let input else { return false }
            return input.setup.activeRoutes(tailnet: input.websiteDomain).contains {
                appliedRemoval(for: $0, in: input, includingNordPins: includingNordPins) != nil
            }
        }

        func holdRemovedNativeEntries(in input: inout Compiler.Input) -> [String: Blocked] {
            holdRemovedPins(in: &input, includingNordPins: false)
        }

        /// Recovery replays an earlier configuration without picking links. Hold removed pins and routes using them.
        func holdRemovedPins(in input: inout Compiler.Input, includingNordPins: Bool = true) -> [String: Blocked] {
            var held: [String: Blocked] = [:]
            let routes = input.setup.activeRoutes(tailnet: input.websiteDomain)
            for route in routes {
                if let reason = appliedRemoval(for: route, in: input, includingNordPins: includingNordPins) {
                    held[route.id] = reason
                }
            }
            for route in routes where !route.viaNative && input.links[route.id] != nil && held[route.id] == nil {
                guard let entry = route.via.flatMap(input.setup.route), held[entry.id] != nil else { continue }
                held[route.id] = .unreachable("\(route.name) waits for \(entry.name), the route it goes through")
            }
            for id in held.keys {
                input.links.removeValue(forKey: id)
                input.blocked.insert(id)
            }
            return held
        }
    }

    /// Changes that must reach the engine before a provider can delay them. A ready route also needs the new app
    /// rules installed when another route is waiting, otherwise apps leaving Direct still use their real address.
    /// - Parameter suffixes: the tailnet domain the running input and the new one hand the engine (`Compiler.Input.tsSuffix`),
    ///   when the caller has them: the first exit node turns it on with the switches and the saved domain alike.
    static func needsInterim(from old: Setup?, to new: Setup, revoking: Bool = false, suffixes: (old: String?, new: String?)? = nil) -> Bool {
        guard let old else { return false }
        if revoking || old.prefs.directPing && !new.prefs.directPing || old.prefs.lan && !new.prefs.lan { return true }
        // "Block from your home network too": the running rules still let blocked apps reach it.
        if old.prefs.blockedAppsReachLAN && !new.prefs.blockedAppsReachLAN && old.apps.values.contains(BLOCK) { return true }
        if old.home.nbSuffixAllowed != new.home.nbSuffixAllowed || localDNSRulesChanged(from: old, to: new) { return true }
        let active = new.activeRoutes
        let routes = Set(active.map(\.id))
        let disguisedRoutes = Set(active.lazy.filter { !$0.imported && new.disguiseMode($0.loc.provider) != nil }.map(\.id))
        func changes(_ before: String, _ after: String) -> Bool {
            (before == DIRECT && routes.contains(after)) || (before != BLOCK && after == BLOCK)
                // Hold a move from another tunnel while the required disguised link is looked up.
                || (before != after && disguisedRoutes.contains(after) && old.route(before) != nil)
        }
        // Any change to the websites counts: a website's rule sits before its app's, so one given a route, moved or
        // blocked may be leaving Direct whatever its app does. So does a change to what the engine does with them that
        // leaves the saved websites alike: the tailnet's domain accepted and the switches that decide which private names
        // answer before them (Reach your tailnet, Reach devices on this network), which can take names under a saved
        // public website away from it; and the filter that looks a Direct website's names up.
        // A route given a Via, or one whose Via changed (another entry, or one tunnel by the provider's multi-hop): the
        // tunnel that runs now goes straight to its server, so it stops at once (the interim pick holds the route until
        // its entry is up) rather than run on until the providers have answered.
        let oldActive = Set(old.activeRoutes.map(\.id))
        // Any change that puts traffic on a Via route (a route not running before, or one whose Via changed) takes the
        // interim path, and so does one that removes or invalidates an entry: the routes that depended on it are held.
        let viaChanged = new.activeRoutes.contains { r in
            r.via != nil && (!oldActive.contains(r.id) || old.route(r.id).map { $0.via != r.via || $0.viaNative != r.viaNative } != false)
        } || old.activeRoutes.contains { o in
            o.via != nil && new.route(o.id).map { $0.via != nil && new.viaProblem($0) != nil } == true
        }
        // Traffic moving onto a route that goes by the provider's own multi-hop: its tunnel is asked for again each time.
        let native = Set(new.routes.filter { $0.viaNative && $0.via != nil }.map(\.id))
        let toNative = !native.isEmpty && ((native.contains(new.defaultRoute) && old.defaultRoute != new.defaultRoute)
            || Set(old.apps.keys).union(new.apps.keys).contains { native.contains(new.routeOf($0)) && old.routeOf($0) != new.routeOf($0) }
            || new.sites.contains { native.contains($0.value) && old.sites[$0.key] != $0.value })
        return viaChanged || toNative || changes(old.defaultRoute, new.defaultRoute) || old.sites != new.sites
            || old.home.tailscale != new.home.tailscale
            || Set(Compiler.homeSubnets(old)) != Set(Compiler.homeSubnets(new))
            || Sites.tailnet(of: old) != Sites.tailnet(of: new)
            || suffixes.map { Compiler.tsSuffix($0.old) != Compiler.tsSuffix($0.new) } == true
            || !new.sites.isEmpty && old.prefs.effectiveFilter != new.prefs.effectiveFilter
            || Set(old.apps.keys).union(new.apps.keys).contains { changes(old.routeOf($0), new.routeOf($0)) }
            // "Mullvad-owned servers only" turned on: a running route on a rented server stops at once (the interim
            // pick holds it) rather than run on until Mullvad's list has been read for an owned one.
            || old.opt("mullvad", "owned") != "on" && new.opt("mullvad", "owned") == "on"
                && new.activeRoutes.contains { !$0.imported && $0.loc.provider == "mullvad" && $0.loc.pinned == nil }
            // Disguise turned on: a running plain tunnel stops at once (the interim pick puts the disguised one in
            // its place, or holds the route when its server has none) rather than run on plain until the list is read.
            || new.activeRoutes.contains { !$0.imported && old.disguiseMode($0.loc.provider) == nil && new.disguiseMode($0.loc.provider) != nil }
            // A running route edited onto a provider that needs a disguise (same id, so no app or default moves): its old
            // tunnel stops at once too, whatever the provider's switch did.
            || new.activeRoutes.contains { r in
                guard !r.imported, let mode = new.disguiseMode(r.loc.provider), oldActive.contains(r.id), let was = old.route(r.id) else { return false }
                return was.imported || old.disguiseMode(was.loc.provider) != mode
            }
    }

    /// The change takes away something the rules running for [old] still allow: an app or the default leaving Direct
    /// (for a VPN route, a Block, or a route that can't run), a new Block, or a website rule that sent it Direct
    /// removed, or a route given to a website that had no rule or went Direct, local-network access turned off, the kill
    /// switch raised, or any change to the home networks (erring toward restricting). The rules that ran would let that traffic out without the VPN (`Lifecycle.recovery`). Websites
    /// by their own rules only, erring toward restricting. A move between VPN routes, a Block removed, local-network
    /// access turned on, the kill switch lowered or a favourite restricts nobody.
    static func restricts(from old: Setup, to new: Setup) -> Bool {
        func restricted(_ before: String, _ after: String) -> Bool {
            (before == DIRECT && after != DIRECT) || (before != BLOCK && after == BLOCK)
        }
        func site(_ o: String?, _ n: String?) -> Bool {
            guard o != n else { return false }
            guard let n else { return o == DIRECT }
            return n != DIRECT && (n == BLOCK || o == nil || o == DIRECT)
        }
        // Local-network access turned off (the rules that ran send every app's local traffic direct, `Compiler`), or the
        // kill switch raised: Internet keeps traffic in while the tunnel is down, Home takes blocked apps off the home network.
        let level = KillLevel.allCases
        return old.prefs.lan && !new.prefs.lan || homeRestricts(from: old.home, to: new.home)
            || old.prefs.directPing && !new.prefs.directPing
            || localDNSRulesChanged(from: old, to: new)
            || level.firstIndex(of: new.prefs.killLevel)! > level.firstIndex(of: old.prefs.killLevel)!
            || restricted(old.defaultRoute, new.defaultRoute)
            || Set(old.apps.keys).union(new.apps.keys).contains { restricted(old.routeOf($0), new.routeOf($0)) }
            || Set(old.sites.keys).union(new.sites.keys).contains { site(old.sites[$0], new.sites[$0]) }
    }

    /// A home network change, ignoring the sign-in key and method: they let nothing new in or out, and a running record keeps
    /// no key once the node is enrolled (`Running.recorded`), so every takeover would otherwise count as restricting.
    /// A tailnet DNS copy added, changed or dropped still counts (`TsDnsTests.testTailnetDNSChangesAreRestrictive`).
    static func homeRestricts(from old: Home, to new: Home) -> Bool {
        var o = old, n = new
        // The key reaches the configuration only before enrolment (`Compiler`): ignored only for the same enrolled node.
        if o.tsEnrolled != nil, o.tsEnrolled == n.tsEnrolled { o.tsAuthKey = nil; n.tsAuthKey = nil }
        o.tsMethod = nil; n.tsMethod = nil
        return o != n
    }

    /// Adding a rule protects a name. Removing or editing one withdraws permission to use its old resolver path.
    /// The compiler orders rules by suffix specificity, so moving a rule in the saved list changes nothing.
    private static func localDNSRulesChanged(from old: Setup, to new: Setup) -> Bool {
        // The tailnet DNS switch changes which resolver private names may use, like a rule change.
        !canReplayLocalDNS(old.prefs.dnsRules, saved: new) || old.prefs.tailnetDns != new.prefs.tailnetDns
            || !localDNSTunnelsMatch(old.prefs.dnsRules, from: old.home, to: new.home)
            || !netbirdReplayMatches(old, new)
    }

    static func canReplayLocalDNS(_ rules: [DnsRule], saved: Setup) -> Bool {
        let current = saved.prefs.dnsRules
        return rules == current || Set(rules) == Set(current)
    }

    static func canReplayLocalDNS(_ rules: [DnsRule], replaying previous: Setup, saved: Setup) -> Bool {
        canReplayLocalDNS(rules, saved: saved)
            && previous.home.tsDns == saved.home.tsDns
            && previous.prefs.tailnetDns == saved.prefs.tailnetDns
            && localDNSTunnelsMatch(rules, from: previous.home, to: saved.home)
            && tailnetDNSTunnelMatches(previous, saved)
            && netbirdReplayMatches(previous, saved)
    }

    /// A setup using a withdrawn account cannot run or be put back from a previous input.
    static func netbirdAccountCurrent(_ input: Setup, saved: Setup?) -> Bool {
        guard input.netbird else { return true }
        guard let saved else { return true }
        return saved.home.nbAccount == input.home.nbAccount
    }

    /// The NetBird exits among [blocked] that only wait: for a new sign-in, or for the network to offer them again.
    static func heldNetbirdExits(_ blocked: [String: Blocked], in s: Setup) -> Set<String> {
        Set(blocked.filter { id, why in
            guard s.route(id)?.nbExit != nil else { return false }
            return switch why {
            case .noLongerOffered: true
            case .signedOut: s.home.netbirdReady && s.home.nbRefused
            default: false
            }
        }.keys)
    }

    static func netbirdSignedInAgain(_ input: Setup, committed: Setup?) -> Bool {
        input.netbird && input.home.nbBrowserSignIn != committed?.home.nbBrowserSignIn
    }

    static func netbirdGrantStale(_ input: Setup, saved: Setup?) -> Bool {
        guard let saved, input.home.nbSignInHost != nil || input.home.nbSignInApp != nil else { return false }
        return input.home.nbSignInHost != saved.home.nbSignInHost || input.home.nbSignInApp != saved.home.nbSignInApp
    }

    static func netbirdCanInstall(_ input: Setup, saved: Setup?) -> Bool {
        let home = input.home
        guard input.netbird || home.nbSignInHost != nil || home.nbSignInApp != nil else { return true }
        guard let saved, netbirdAccountCurrent(input, saved: saved) else { return false }
        if input.netbird, !saved.netbird || home.nbSetupKey != saved.home.nbSetupKey || home.nbBrowserSignIn != saved.home.nbBrowserSignIn { return false }
        return !netbirdGrantStale(input, saved: saved)
    }

    static func netbirdMayRetryInstall(_ input: Setup, saved: Setup?, ownsOperation: Bool) -> Bool {
        ownsOperation && saved != nil && !netbirdCanInstall(input, saved: saved)
    }

    /// A replay may keep NetBird DNS only when the account, enabled names, and exit still agree.
    private static func netbirdReplayMatches(_ old: Setup, _ new: Setup) -> Bool {
        guard old.netbird || new.netbird || old.nbExit != nil || new.nbExit != nil else { return true }
        return netbirdAccountCurrent(old, saved: new) && old.home.nbAccount == new.home.nbAccount
            && old.home.nbSetupKey == new.home.nbSetupKey && old.home.nbBrowserSignIn == new.home.nbBrowserSignIn
            && old.home.netbird == new.home.netbird
            && old.home.nbSuffixAllowed == new.home.nbSuffixAllowed && old.home.nbRefused == new.home.nbRefused
            && old.home.nbSignInHost == new.home.nbSignInHost && old.home.nbSignInApp == new.home.nbSignInApp
            && old.prefs.netbirdDns == new.prefs.netbirdDns
            && (!old.prefs.netbirdDns || old.home.nbDns == new.home.nbDns)
            && old.nbExit == new.nbExit
    }

    /// Tailnet-derived rules travel through Tailscale too (Android's FakePool checks them like manual ones): with any in
    /// effect, the switch and control server must be unchanged, even when the saved copy itself is the same.
    private static func tailnetDNSTunnelMatches(_ old: Setup, _ new: Setup) -> Bool {
        func inEffect(_ s: Setup) -> Bool { s.prefs.tailnetDns && s.home.tsDns?.withRoutes != nil }
        guard inEffect(old) || inEffect(new) else { return true }
        return old.home.tailscale == new.home.tailscale && old.home.tsControlUrl == new.home.tsControlUrl
    }

    /// Like Android's FakePool, compare the whole peer or the Tailscale control server and switch. Mac also records
    /// the enrolled node. Only compare the tunnels that the rules use.
    private static func localDNSTunnelsMatch(_ rules: [DnsRule], from old: Home, to new: Home) -> Bool {
        rules.allSatisfy { rule in
            switch rule.via {
            case .netbird: return old.netbird == new.netbird && old.nbAccount == new.nbAccount
            case .wireGuard: return old.wg == new.wg
            case .tailscale:
                // A first enrolment on the same server is the same tunnel (Android compares only switch and server).
                return old.tailscale == new.tailscale && old.tsControlUrl == new.tsControlUrl
                    && (old.tsEnrolled == new.tsEnrolled || old.tsEnrolled == nil)
            }
        }
    }

    /// The usual recovery sequence can replay the previous config after deny-all fails. Changes to DNS rules or their
    /// tunnels could send names through a path the saved setup no longer permits. Keep only steps that use the saved policy.
    static func recoverySteps(_ steps: [Lifecycle.Recovery], from old: Setup, to new: Setup) -> [Lifecycle.Recovery] {
        guard !canReplayLocalDNS(old.prefs.dnsRules, replaying: old, saved: new) else { return steps }
        return steps.filter { $0 != .previous }
    }

    /// A route restored without its keys, or one given an own server still waiting for its config however it got there:
    /// it has no tunnel to run, and its traffic is refused rather than sent anywhere else.
    static func keyLeftOut(_ r: Route, in setup: Setup) -> Bool {
        r.keyless || (r.own.map { id in setup.servers.contains { $0.id == id && $0.keyless } } ?? false)
    }

    /// Whether a pick can't run at all: every route that carries traffic is blocked, and not only because it waits for
    /// its config (`keyLeftOut`). One that only waits runs with its apps refused, keeping them in the tunnel: nothing a
    /// retry does would bring its config back.
    static func nothingRuns(_ blocked: [String: Blocked], active: Int) -> Bool {
        active > 0 && blocked.count == active && !blocked.values.allSatisfy { $0 == .keyLeftOut }
    }

    /// The tunnel of an imported route, as its config gives it; nil for a provider route.
    static func imported(_ r: Route) -> Link? {
        if let w = r.wg {
            return .wg(Server(name: w.name, host: w.endpoint.split(separator: ":", omittingEmptySubsequences: false).dropLast().joined(separator: ":"), ip: "", publicKey: w.publicKey, load: 0), w)
        }
        if let o = r.ovpn { return .ovpn(Server(name: o.name, host: o.name, ip: "", publicKey: "", load: 0), o) }
        if let s = r.ss { return .ss(Server(name: r.name, host: s.server, ip: s.server, publicKey: "", load: 0), s) }
        if let x = r.socks5 { return .socks5(Server(name: x.name, host: x.host, ip: x.host, publicKey: "", load: 0), x) }
        if let x = r.tsExit { return .ts(Server(name: r.name, host: x, ip: "", publicKey: "", load: 0)) }
        return nil
    }

    /// Fallback-cache key: a pinned route is its own entry, so it can never inherit another server's tunnel.
    static func serverKey(_ r: Route, _ l: Link) -> String { "\(r.loc.provider)|\(serverId(l.server))" }
    /// A route's own count of Automatic's port steps, carried when a dead route moves to another server (`steps`): a new
    /// server at the first port again would fail the same way on a network that blocks that port. Keyed by the route and
    /// where the user sent it, so a route the user changes to another provider or place starts over.
    static func routeStepKey(_ r: Route) -> String {
        "route|\(r.id)|\(r.loc.provider)|\(r.loc.countryId ?? -1)|\(r.loc.cityId ?? -1)|\(r.loc.region ?? "")|\(r.loc.group ?? "")"
    }
    /// The port step each route's tunnel takes (route id → step): its server's, or more if the route brought steps from a
    /// dead server and is alone on its new one. Routes that share a server take the server's step, so they never dial
    /// two ports of one server (a clash that would block one of them), and one that answers there shows which port works.
    static func steps(_ setup: Setup, _ links: [String: Link], step: [String: Int]) -> [String: Int] {
        var onServer: [String: Int] = [:]
        for (id, l) in links { if let r = setup.route(id), !r.imported { onServer[serverKey(r, l), default: 0] += 1 } }
        var out: [String: Int] = [:]
        for (id, l) in links {
            guard let r = setup.route(id), !r.imported else { continue }
            let key = serverKey(r, l), own = step[key] ?? 0
            out[id] = onServer[key] == 1 ? max(own, step[routeStepKey(r)] ?? 0) : own
        }
        return out
    }

    /// Bound to the account the tunnel was made with: another account of the same provider (signed in after a sign-out)
    /// never falls back on it. Keys saved before carry no account and simply miss.
    static func cacheKey(_ r: Route, account: String?) -> String {
        var unpinned = r.loc
        unpinned.pinned = nil
        // Sorted keys: the key is stored with the cached tunnel, so it must read the same on every launch.
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        let place = (try? encoder.encode(unpinned)).map { String(decoding: $0, as: UTF8.self) } ?? ""
        // Keep the account fingerprint prefix in the same format as earlier builds.
        let owner = account.map { String(Running.fingerprint($0).prefix(16)) } ?? ""
        let group = Nord.needsGroupCheck(r.loc) ? "|group" : ""
        let pin = r.loc.pinned.map { r.loc.provider == "nord" ? "\($0.host.lowercased())|\(pinId($0))" : pinId($0) } ?? ""
        let city = r.loc.pinCity.map { "|\($0)" } ?? ""
        return "\(r.loc.provider)|@\(owner)|\(place)|\(pin)" + city + group
    }

    private static func serverId(_ s: Server) -> String { s.ip.isEmpty ? s.host : s.ip }

    /// A pin without an address (restored from a backup) by its host and name: AirVPN gives every server of a country
    /// one host name, so the host alone would make two such pins one cached tunnel.
    private static func pinId(_ s: Server) -> String { s.ip.isEmpty ? "\(s.host)|\(s.name)" : s.ip }

    /// A provider whose servers share a host name, so a pin is told apart by its server name too.
    static func sharedHost(_ provider: String) -> Bool { provider == "airvpn" || provider == "proton" || provider == "proton-free" }

    /// Which pinned server a route names, for "this server is gone": the provider and host, plus the server's name where
    /// a host stands for several servers (AirVPN's per country) and the technology where a server can be gone for one
    /// and not another (NordVPN's NordLynx and OpenVPN lists). Nil for a route without a pin.
    static func pinKey(_ loc: Location) -> String? {
        guard let p = loc.pinned else { return nil }
        var key = "\(loc.provider)|\(p.host.lowercased())"
        if sharedHost(loc.provider) { key += "|\(p.name)" }
        if loc.provider == "nord" { key += "|\(Nord.tech(loc))|\(loc.group ?? "legacy_standard")" }
        return key
    }

    /// Imported configs as they are; provider routes get the best server now, keeping the current one if the route's
    /// location didn't change, and falling back to the last good one if the API is down. An unpinned route that lands
    /// on a server another route already uses is moved to a different server of its location. A pinned route is never
    /// moved: it shares that server's tunnel (see `Compiler`) or fails.
    /// - Parameter avoid: servers ("provider|ip") to stay away from: ones that just stopped answering.
    static func pick(
        _ setup: Setup, keep: [String: Link], applied: Setup?, appliedAccounts: [String: String], accounts: [String: String],
        last: [String: Link], avoid: Set<String> = [], refused: [String: Blocked] = [:], gone: RemovedPins = RemovedPins(), deferred: [String: Blocked] = [:], portStep: [String: Int] = [:], offline: Bool = false,
        offeredNetbirdExits: Set<String>? = nil, providers: (String) -> (any Provider)?
    ) async throws -> Result {
        var used = avoid
        var out: [String: Link] = [:]
        var blocked: [String: Blocked] = [:]
        var unusableKeys: [String: Blocked] = [:]
        let activeIDs = Set(setup.activeRoutes.map(\.id))
        let otherNodes = Compiler.otherNodes(setup)
        func requireOfferedDisguise(_ link: Link, for route: Route) throws {
            let provider = route.loc.provider
            if let mode = setup.disguiseMode(provider), case .wg = link, !link.offers(mode) {
                throw NoDisguise(provider: providers(provider)?.name ?? provider, server: link.server.name, mode: mode)
            }
        }
        let nbExit = Compiler.netbirdExitChoice(setup, setup.activeRoutes)
        // The provider's own multi-hop runs on as it was built while its route still goes by it to an unchanged entry.
        func sameHop(_ r: Route, _ l: Link) -> Bool {
            guard hopped(l) else { return true }
            guard r.viaNative, let was = applied?.route(r.id), was.viaNative, was.via == r.via else { return false }
            return applied?.route(r.via)?.loc == setup.route(r.via)?.loc
        }
        for r in setup.activeRoutes {
            if r.nbExit != nil {
                blocked[r.id] = Compiler.netbirdExitBlock(r, in: setup, chosen: nbExit, offered: offeredNetbirdExits)
                continue
            }
            if keyLeftOut(r, in: setup) { blocked[r.id] = .keyLeftOut; continue }
            // A Via that can't be used stops the route before any provider is asked anything (PIA's set-up would reach the exit).
            if let why = setup.viaProblem(r) { blocked[r.id] = .unreachable(why); continue }
            // Never retried, as only an edit changes it.
            if let used = otherNodes[r.id] {
                blocked[r.id] = .otherExit("Tailscale uses one exit node at a time, now the one of \(used.name). Choose the same node for \(r.name)")
                continue
            }
            if let reason = gone.reason(for: r) { blocked[r.id] = reason; continue }
            if let entry = r.via, !activeIDs.contains(entry), let reason = gone.nativeEntryReason(for: r, in: setup) {
                blocked[r.id] = reason; continue
            }
            if let reason = deferred[r.id] {
                // A deferred display reason is not fresh evidence about a route's current entry pin.
                switch reason {
                case .nativeEntryRemoved: break
                default: blocked[r.id] = reason; continue
                }
            }
            if !r.imported, let reason = refused[r.loc.provider] { blocked[r.id] = reason; continue }
            let link: Link
            do {
                if let l = imported(r) {
                    link = l
                } else if let k = keep[r.id], let a = applied?.route(r.id), !a.imported, a.loc == r.loc, a.viaNative == r.viaNative, sameHop(r, k),
                          appliedAccounts[r.loc.provider] == accounts[r.loc.provider],
                          (r.loc.provider != "mullvad" || r.loc.pinned != nil || applied?.opt("mullvad", "owned") == setup.opt("mullvad", "owned")),
                          r.loc.pinned != nil || providers(r.loc.provider)?.suits(k.server, opts: setup.opts[r.loc.provider] ?? [:]) != false,
                          (r.loc.pinned != nil || r.loc.group == Nord.dedicatedIp || !avoid.contains(serverKey(r, k))), dialable(k), trusted(k, r, accounts, providers),
                          disguised(setup, r, k), AutoProtocol.matches(r, k) {
                    // `trusted` also requires the provider and a signed-in account: it vouches for a server, not for the
                    // credentials in its tunnel, so two missing accounts never count as the same one.
                    link = k
                } else if offline {
                    guard let p = providers(r.loc.provider) else { throw Fail("Unknown provider \(r.loc.provider)") }
                    guard let account = accounts[p.id] else { throw AuthError("Sign in to \(p.name)") }
                    // Match the online fallback's account, trust, pin, avoidance and owned-server checks.
                    guard !(p.id == "mullvad" && r.loc.pinned == nil && setup.opt(p.id, "owned") == "on"),
                          let cached = last[cacheKey(r, account: account)],
                          (r.loc.pinned != nil || r.loc.group == Nord.dedicatedIp || !avoid.contains(serverKey(r, cached))),
                          dialable(cached), !hopped(cached), trusted(cached, r, accounts, providers), disguised(setup, r, cached), AutoProtocol.matches(r, cached) else {
                        blocked[r.id] = .waiting
                        continue
                    }
                    link = cached
                } else {
                    link = try await fresh(r, accounts, last, used, avoid, setup.opts[r.loc.provider] ?? [:], providers)
                    try requireOfferedDisguise(link, for: r)
                }
                if let why = configProblem(link) { throw Unsupported(why) }
            } catch is CancellationError { throw CancellationError() }
            catch {
                try Task.checkCancellation()
                if !r.imported, r.loc.proto == AutoProtocol.key { AutoProtocol.fallBack(r.id) }
                let provider = providers(r.loc.provider)?.name ?? r.loc.provider
                if error is AuthError {
                    blocked[r.id] = accounts[r.loc.provider] == nil ? .signedOut(provider) : .refused(provider, error.localizedDescription)
                } else if let gone = error as? Catalog.Gone {
                    blocked[r.id] = gone.group ? .noLongerOfferedInGroup(gone.server) : .noLongerOffered(gone.server)
                } else if let e = error as? NoDisguise {
                    blocked[r.id] = .unreachable(e.localizedDescription)
                } else if error is KeyNotReady || error is Unsupported || error is Nord.EmptyRecommendations ||
                            (error is Fail && Nord.needsGroupCheck(r.loc)) {
                    blocked[r.id] = .unreachable(error.localizedDescription)
                } else if let error = error as? Catalog.UnusableKey {
                    let reason = Blocked.unreachable(error.localizedDescription)
                    blocked[r.id] = reason
                    if let pin = pinKey(r.loc) { unusableKeys[pin] = reason }
                } else if error is Catalog.Damaged {
                    blocked[r.id] = .unreachable(error.localizedDescription)
                } else {
                    blocked[r.id] = .unreachable("can't reach its servers right now")
                }
                continue
            }
            if !r.imported { used.insert("\(r.loc.provider)|\(serverId(link.server))") }
            out[r.id] = link
        }
        if !offline, setup.opt("mullvad", "owned") == "on", let provider = providers("mullvad") {
            let opts = setup.opts["mullvad"] ?? [:]
            let ownedRoutes = setup.activeRoutes.filter { !$0.imported && $0.loc.provider == "mullvad" && $0.loc.pinned == nil }
            func disqualified(_ route: Route) -> Bool {
                out[route.id].map { !provider.suits($0.server, opts: opts) } ?? false
            }
            // A later list read can disqualify an earlier pick. Try replacing each such link once.
            for r in ownedRoutes where disqualified(r) {
                out[r.id] = nil
                do {
                    let link = try await fresh(r, accounts, last, used, avoid, opts, providers)
                    try requireOfferedDisguise(link, for: r)
                    used.insert("mullvad|\(serverId(link.server))")
                    out[r.id] = link
                } catch is CancellationError { throw CancellationError() }
                catch let refusal as AuthError {
                    blocked[r.id] = .refused(provider.name, refusal.localizedDescription)
                    break // The provider refusal below also blocks its other routes.
                } catch let e as NoDisguise {
                    blocked[r.id] = .unreachable(e.localizedDescription)
                } catch {
                    try Task.checkCancellation()
                    blocked[r.id] = .unreachable("No Mullvad-owned server for \(r.loc.label) right now. Try again later.")
                }
            }
            // The replacements can read the list too. Check the result without further requests.
            for r in ownedRoutes where disqualified(r) {
                out[r.id] = nil
                blocked[r.id] = .unreachable("The latest list no longer shows this server as Mullvad-owned. Try again later.")
            }
        }
        for r in setup.activeRoutes where !r.imported {
            if let refusal = setup.activeRoutes.lazy.compactMap({ other -> Blocked? in
                guard !other.imported, other.loc.provider == r.loc.provider, let reason = blocked[other.id] else { return nil }
                if case .refused = reason { return reason }
                return nil
            }).first {
                blocked[r.id] = refusal; out.removeValue(forKey: r.id)
            }
            if r.loc.pinned != nil, let gone = setup.activeRoutes.lazy.compactMap({ other -> Blocked? in
                guard !other.imported, other.loc.pinned != nil, pinKey(other.loc) == pinKey(r.loc),
                      let reason = blocked[other.id] else { return nil }
                if case .noLongerOffered = reason { return reason }
                if case .noLongerOfferedInGroup = reason { return reason }
                return nil
            }).first {
                blocked[r.id] = gone; out.removeValue(forKey: r.id)
            }
            if let pin = pinKey(r.loc), let reason = unusableKeys[pin], out.removeValue(forKey: r.id) != nil {
                blocked[r.id] = reason
            }
        }
        // The provider's own multi-hop: the exit's tunnel goes to its forwarding port at the entry's server. The entry
        // needs no tunnel of its own: its server is asked for when no app uses it. Anything missing blocks the route.
        var knownGone = gone
        knownGone.remember(blocked, setup: setup, accounts: accounts)
        var bases: [String: Link] = [:] // the exits as picked, for the fallback cache: a multi-hop is never kept there
        for r in setup.activeRoutes where r.viaNative && out[r.id] != nil {
            // Running as it was built (`sameHop`): built again only if the entry's own tunnel is on another server now.
            if case .wg(_, let peer, _, _)? = out[r.id], let was = peer.hopEntry, let entry = r.via {
                if case .wg(let s, _, _, _)? = out[entry] { if s.ip == was { continue } } else {
                    // An entry that only waits for its own tunnel still forwards; a removed or refused one is never used.
                    switch blocked[entry] {
                    case nil, .waiting, .unreachable: continue
                    default: break
                    }
                }
            }
            do {
                let hopped = try await nativeHop(r, setup: setup, out: out, blocked: blocked, gone: knownGone, refused: refused, accounts: accounts, offline: offline, providers: providers)
                bases[r.id] = out[r.id]
                out[r.id] = hopped
            } catch is CancellationError { throw CancellationError() }
            catch let e as Hop {
                out.removeValue(forKey: r.id); blocked[r.id] = e.reason
                if case .nativeEntryRemoved = e.reason {
                    knownGone.remember([r.id: e.reason], setup: setup, accounts: accounts)
                }
            }
            catch let e as AuthError {
                out.removeValue(forKey: r.id)
                let name = providers(setup.route(r.via ?? "")?.loc.provider ?? "")?.name ?? r.loc.provider
                blocked[r.id] = accounts[r.loc.provider] == nil ? .signedOut(name) : .refused(name, e.localizedDescription)
            } catch {
                try Task.checkCancellation()
                out.removeValue(forKey: r.id)
                blocked[r.id] = .unreachable("\(r.name): can't reach its entry's servers right now")
            }
        }
        // An earlier pick in this pass may have used a saved pin before a later lookup confirmed its removal.
        for r in setup.activeRoutes where out[r.id] != nil {
            if let reason = knownGone.reason(for: r) ?? knownGone.nativeEntryReason(for: r, in: setup) {
                blocked[r.id] = reason; out.removeValue(forKey: r.id)
            }
        }
        let selected = out
        out = ported(setup, out, step: portStep)
        for id in Compiler.clashes(setup, out) { out.removeValue(forKey: id); blocked[id] = .clash }
        // Via, once every entry is settled: a route whose entry can't be used or isn't connected is blocked, never sent
        // straight to its server instead; only a WireGuard tunnel can go through another.
        for r in setup.activeRoutes where r.via != nil && out[r.id] != nil {
            if let why = viaBlock(r, setup: setup, out: out, providers: providers) { out.removeValue(forKey: r.id); blocked[r.id] = .unreachable(why) }
        }
        let remember = Dictionary(setup.activeRoutes.filter { !$0.imported }.compactMap { r -> (String, Link)? in
            guard let link = out[r.id] else { return nil }
            // A Shadowsocks hop uses the relay's inner WireGuard port from the original pick.
            let ssBase = setup.disguiseMode(r.loc.provider) == .shadowsocks ? selected[r.id] : nil
            let kept = bases[r.id] ?? ssBase ?? link
            return hopped(kept) ? nil : (cacheKey(r, account: accounts[r.loc.provider]), kept)
        }) { $1 }
        // A provider can return success after its request was cancelled. Its answer no longer belongs to this pick.
        try Task.checkCancellation()
        return Result(links: out, remember: remember, blocked: blocked)
    }

    private static func configProblem(_ l: Link) -> String? {
        switch l {
        case .ovpn(_, let o): return Manual.ovpnProblem(o)
        case .ss(_, let p): return Manual.ssModeProblem(p)
        default: return nil
        }
    }

    /// Why a Via route can't be used with the tunnels picked, or nil when it can.
    private static func viaBlock(_ r: Route, setup: Setup, out: [String: Link], providers: (String) -> (any Provider)?) -> String? {
        if let why = setup.viaProblem(r) { return why }
        guard case .wg(_, let peer, _, _)? = out[r.id] else { return "Via works for WireGuard routes only" }
        if !r.viaNative {
            let host = peer.endpoint.split(separator: ":", omittingEmptySubsequences: false).dropLast().joined(separator: ":").trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            if !FilterServer.ipv4(host) { return "\(r.name) needs an IPv4 server address to go through another route" }
        }
        guard let entry = r.via.flatMap(setup.route) else { return nil }
        // Not tried together yet: blocked rather than sent without the disguise or the Via.
        if let x = [r, entry].first(where: { !$0.imported && setup.disguiseMode($0.loc.provider) != nil }) {
            return "\(r.name): Disguise doesn't work with Via yet. Turn Disguise off on the \(providers(x.loc.provider)?.name ?? x.loc.provider) page, or remove the Via"
        }
        if !r.viaNative {
            guard case .wg? = out[entry.id] else { return "\(r.name) waits for \(entry.name), the route it goes through" }
        }
        return nil
    }

    private static func nativeEntryRemoved(_ r: Route, entry: Route, server: String) -> Blocked {
        .nativeEntryRemoved(server: server, message: "\(r.name): its entry \(entry.name) is on a server that's no longer offered. Choose another for \(entry.name)")
    }

    /// A route blocked for a reason the picker words itself (see `nativeHop`).
    private struct Hop: Error { let reason: Blocked }

    /// `r`'s tunnel as the provider's own multi-hop: the exit's key and server key, dialed at the entry server's address
    /// on the exit's forwarding port. The entry's server is the entry route's own when it runs, else asked for (never
    /// while offline: the route waits until then, it is never left straight). The two must be in different countries.
    private static func nativeHop(_ r: Route, setup: Setup, out: [String: Link], blocked: [String: Blocked], gone: RemovedPins, refused: [String: Blocked],
                                  accounts: [String: String], offline: Bool, providers: (String) -> (any Provider)?) async throws -> Link {
        guard let v = r.via, let e = setup.route(v), case .wg(let server, var peer, let ports, let entries)? = out[r.id] else {
            throw Hop(reason: .unreachable("\(r.name): multi-hop works for WireGuard routes only"))
        }
        guard let port = peer.hopPort else {
            throw Hop(reason: .unreachable("\(r.name): \(server.name) doesn't say how to reach it by multi-hop right now. Try again later, or use two tunnels"))
        }
        let entry: Server
        if case .wg(let s, _, _, _)? = out[e.id] { entry = s }
        // The main pick's word on the entry stands: one it blocked is not asked for again, nor a removed or refused one.
        else if blocked[e.id] != nil || setup.activeRoutes.contains(where: { $0.id == e.id }) {
            throw Hop(reason: .unreachable("\(r.name) waits for \(e.name), the route it goes through"))
        }
        else if let why = gone.nativeEntryReason(for: r, in: setup) ?? refused[e.loc.provider] { throw Hop(reason: why) }
        else if offline { throw Hop(reason: .waiting) }
        else {
            guard let p = providers(e.loc.provider) else { throw Fail("Unknown provider \(e.loc.provider)") }
            guard let account = accounts[p.id] else { throw AuthError("Sign in to \(p.name) for \(e.name)") }
            do {
                guard case .wg(let s, _, _, _) = try await p.connect(AutoProtocol.resolved(e), account, opts: setup.opts[p.id] ?? [:]) else {
                    throw Hop(reason: .unreachable("\(r.name): its entry \(e.name) is not a WireGuard route"))
                }
                entry = s
            } catch let removed as Catalog.Gone {
                throw Hop(reason: nativeEntryRemoved(r, entry: e, server: removed.server))
            } catch let error as Catalog.UnusableKey {
                throw Hop(reason: .unreachable("\(r.name): \(error.localizedDescription)"))
            }
        }
        guard Catalog.Entry.publicIPv4(entry.ip) else { throw Hop(reason: .unreachable("\(r.name): its entry \(e.name) has no address to connect to")) }
        if entry.ip == server.ip { throw Hop(reason: .unreachable("\(r.name) and its entry are on the same server")) }
        let inEntry = entry.country.isEmpty ? (e.loc.countryCode ?? "") : entry.country
        let inExit = server.country.isEmpty ? (r.loc.countryCode ?? "") : server.country
        if inEntry.isEmpty || inExit.isEmpty || inEntry.caseInsensitiveCompare(inExit) == .orderedSame {
            throw Hop(reason: .unreachable("\(r.name) and its entry must be in two different countries. Pick servers in two countries"))
        }
        peer.endpoint = "\(entry.ip):\(port)"
        peer.hopEntry = entry.ip
        return .wg(server, peer, ports: ports, entries: entries)
    }

    /// A tunnel already made to go through an entry server's address: never kept, cached or reused.
    static func hopped(_ l: Link) -> Bool {
        if case .wg(_, let peer, _, _) = l { return peer.hopEntry != nil }
        return false
    }

    /// A server that can't take a disguised tunnel while the provider page's Disguise is on.
    struct NoDisguise: LocalizedError {
        let provider: String
        let server: String
        let mode: DisguiseMode
        var errorDescription: String? { "\(server) can't be reached through \(mode.name) right now. Pick another server, or turn Disguise off on the \(provider) page" }
    }

    /// With Disguise on for its provider, a WireGuard link must offer the requested hop.
    static func disguised(_ setup: Setup, _ r: Route, _ l: Link) -> Bool {
        disguised(setup.opts[r.loc.provider] ?? [:], r, l)
    }

    /// Check the provider and Via entry of each replayed route against the currently saved Disguise preference.
    /// A plain entry also disqualifies its exits. IVPN's offered V2Ray data does not prove that the hop ran.
    /// A Shadowsocks link serves as both the offer and the compiled hop, so check the replayed setup when available.
    static func plainRoutes(saved: Setup, links: [String: Link], replaying routes: [Route]? = nil, installedSetup: Setup? = nil) -> Set<String> {
        let active = routes ?? saved.routes.filter { links[$0.id] != nil }
        let plain = Set(active.filter { r in
            let provider = r.loc.provider
            guard !r.imported, let mode = saved.disguiseMode(provider), case .wg(_, let peer, _, _)? = links[r.id] else { return false }
            return !peer.hasInstalledDisguise(mode)
                || (mode == .shadowsocks && installedSetup.map { $0.disguiseMode(provider) != mode } == true)
        }.map(\.id))
        return plain.union(active.filter { $0.via.map(plain.contains) == true }.map(\.id))
    }

    /// The same from a provider's raw options, for the cache that stands in after a failed lookup.
    static func disguised(_ opts: [String: String], _ r: Route, _ l: Link) -> Bool {
        guard !r.imported, let mode = Setup.disguiseMode(r.loc.provider, opts: opts), case .wg = l else { return true }
        return l.offers(mode)
    }

    /// Applies the selected provider ports to the links. `step` is the number of ports that have failed, per tunnel (provider and
    /// server, `serverKey`): routes on one server share it, another server keeps its port. A route the health round moved
    /// to another server carries its own count (`routeStepKey`), so it goes on from the port it had reached (`steps`).
    static func ported(_ setup: Setup, _ links: [String: Link], step: [String: Int]) -> [String: Link] {
        let stepFor = steps(setup, links, step: step)
        var lists: [String: [Int]] = [:]
        for id in links.keys.sorted() {
            guard let r = setup.route(id), !r.imported, case .wg(_, let p, let ports, _) = links[id], !ports.isEmpty, p.hopEntry == nil else { continue }
            if lists[r.loc.provider] == nil { lists[r.loc.provider] = ports }
        }
        let plain = links.mapValuesWithKey { id, link in
            guard case .wg(let server, var peer, let ports, let entries) = link else { return link }
            // The provider's multi-hop has its own forwarding port at the entry: no port or entry setting moves it.
            if peer.hopEntry != nil, let route = setup.route(id), !route.imported {
                peer.mtu = Int(setup.opt(route.loc.provider, "mtu") ?? "") ?? 1280
                peer.junk = setup.opt(route.loc.provider, "junk") == "on" ? ProviderOption.junkCount : 0
                (peer.vmess, peer.disguise, peer.ss) = (nil, nil, nil)
                return .wg(server, peer, ports: ports, entries: entries)
            }
            guard let route = setup.route(id), !route.imported else {
                peer.mtu = min(peer.mtu, 1280)
                peer.junk = 0
                (peer.vmess, peer.disguise, peer.ss) = (nil, nil, nil)
                return .wg(server, peer, ports: ports, entries: entries)
            }
            let provider = route.loc.provider
            let mode = setup.disguiseMode(provider)
            if mode != .shadowsocks || !link.offers(.shadowsocks) { peer.ss = nil }
            // Shadowsocks Disguise: the tunnel goes inside the hop to the relay's own WireGuard port behind it. The relay's
            // endpoint stays as picked, and the port, entry, packet-size and junk settings don't apply.
            if peer.ss != nil {
                (peer.vmess, peer.mtu, peer.junk) = (nil, 1280, 0)
                return .wg(server, peer, ports: ports, entries: entries)
            }
            if let colon = peer.endpoint.lastIndex(of: ":") {
                var host = String(peer.endpoint[..<colon])
                // A tunnel that was disguised dials its V2Ray server's WireGuard port: not one to go back to.
                let oldPort = peer.vmess == nil ? String(peer.endpoint[peer.endpoint.index(after: colon)...]) : String(Ivpn.port)
                let offered = ports.isEmpty ? (lists[provider] ?? []) : ports
                // IVPN's fixed-port choices come from the complete server list; its automatic list is a smaller subset.
                let fixed = setup.opt(provider, "port").flatMap(Int.init).flatMap {
                    (offered.contains($0) || (provider == "ivpn" && (1...65535).contains($0))) ? $0 : nil
                }
                let offset = max(0, stepFor[id] ?? 0)
                let picked = fixed ?? (offered.isEmpty ? nil : offered[offset % offered.count])
                // A port the server takes on one entry address only goes to that entry, whatever the entry setting says. A
                // tunnel that doesn't know that entry would dial nowhere: it takes the first port any entry takes.
                let only = provider == "airvpn" ? AirVpn.portEntry : [:]
                let needs = picked.flatMap { only[$0] }
                let fits = needs.map { $0 <= entries.count } ?? true
                let port = (fits ? picked : offered.first { only[$0] == nil }).map(String.init) ?? oldPort
                let entry = fits ? needs : nil
                if let index = entry ?? setup.opt(provider, "entry").flatMap(Int.init), index > 0, index <= entries.count { host = entries[index - 1] }
                peer.endpoint = "\(host):\(port)"
            }
            peer.mtu = Int(setup.opt(provider, "mtu") ?? "") ?? 1280
            peer.vmess = nil
            peer.junk = setup.opt(provider, "junk") == "on" ? ProviderOption.junkCount : 0
            // Disguised: the tunnel goes inside V2Ray to the server's own WireGuard port behind it. The port setting
            // doesn't apply, and the small packet size does. A server without the data stays plain here and is held
            // back by `disguised` before this (and refused by the compiler if it ever got this far).
            if mode == .v2ray, let d = peer.disguise,
               let colon = peer.endpoint.lastIndex(of: ":") {
                peer.endpoint = "\(peer.endpoint[..<colon]):\(d.wgPort)"
                peer.vmess = d.vmess
                peer.mtu = 1280
            }
            return .wg(server, peer, ports: ports, entries: entries)
        }
        // The exit's packet and WireGuard's outer headers must fit inside the entry tunnel.
        return plain.mapValuesWithKey { id, link in
            guard case .wg(let server, var peer, let ports, let entries) = link,
                  let route = setup.route(id), let via = route.via, !route.viaNative else { return link }
            let entryMtu: Int
            if case .wg(_, let entry, _, _)? = plain[via] { entryMtu = max(entry.mtu, 1280) } else { entryMtu = 1280 }
            peer.mtu = min(peer.mtu, entryMtu - 80)
            return .wg(server, peer, ports: ports, entries: entries)
        }
    }

    /// A provider's WireGuard tunnel names the host and port it dials. One without (a server that had no address) is
    /// never compiled: the engine would get a peer with an empty address.
    static func dialable(_ l: Link) -> Bool {
        guard case .wg(_, let peer, _, _) = l else { return true }
        guard let colon = peer.endpoint.lastIndex(of: ":"), let port = Int(peer.endpoint[peer.endpoint.index(after: colon)...]) else { return false }
        return !peer.endpoint[..<colon].isEmpty && (1...65535).contains(port)
    }

    /// Whether the provider of [r] still vouches for the server of a tunnel an earlier run started ([l], from the record
    /// a takeover reads). False revokes that tunnel once a takeover of it fails (`Lifecycle.revocation`).
    static func vouchedAtTakeover(_ l: Link, _ r: Route, _ accounts: [String: String], _ providers: (String) -> (any Provider)?) -> Bool {
        guard let p = providers(r.loc.provider), dialable(l) else { return false }
        if let proton = p as? any ProtonPlan { return proton.vouchesRecorded(l, account: accounts[p.id]) }
        guard p.vouches(l) else { return false }
        guard let account = accounts[p.id] else { return true }
        return p.trusts(l, account)
    }

    /// A kept or cached tunnel is reused only if its provider still vouches for its server key (`Provider.trusts`).
    static func trusted(_ l: Link, _ r: Route, _ accounts: [String: String], _ providers: (String) -> (any Provider)?) -> Bool {
        // Without the provider or its account nobody vouches for it: connect afresh, which says what's missing.
        guard let p = providers(r.loc.provider), let acc = accounts[p.id] else { return false }
        if p.id == "nord" {
            if let pin = r.loc.pinned {
                guard let host = Catalog.identity(pin.host), host == Catalog.identity(l.server.host) else { return false }
            }
            if r.loc.group == Nord.dedicatedIp, !Nord.matchesDedicated(r.loc, l.server) { return false }
        }
        return p.trusts(l, acc)
    }

    /// A dead standard NordLynx pin can get a new address or key from the public list for the same host.
    static func nordPinsToRefresh(_ setup: Setup, _ links: [String: Link], _ dead: some Collection<String>) -> Set<String> {
        Set(dead.filter { id in
            guard let r = setup.route(id), !r.imported, let link = links[id], case .wg = link,
                  r.loc.provider == "nord", r.loc.pinned != nil else { return false }
            return r.loc.group == nil || r.loc.group == "legacy_standard"
        })
    }

    /// A pin check alone keeps other blocked routes' timers and backoff as they are unless their answer changed.
    static func renewBlockedRetry(_ pinsOnly: Bool, _ previous: [String: Blocked], _ blocked: [String: Blocked]) -> Bool {
        !pinsOnly || previous != blocked
    }

    /// Whether two tunnels are the same peer (an unchanged refresh leaves the engine alone).
    static func samePeer(_ a: Link?, _ b: Link?) -> Bool {
        guard let a, let b, case .wg(_, let pa, _, _) = a, case .wg(_, let pb, _, _) = b else { return false }
        return pa == pb
    }

    private static func nordTimeout(_ error: Error) -> Bool {
        guard let e = error as? URLError else { return false }
        return e.code == .timedOut || e.code == .cannotFindHost || e.code == .dnsLookupFailed
    }

    private static func again(_ p: any Provider, _ r: Route, _ acc: String, _ last: [String: Link], _ used: Set<String>,
                              _ accounts: [String: String], _ opts: [String: String], _ providers: (String) -> (any Provider)?) async throws -> Link? {
        guard p.oneKey, r.loc.pinned == nil, let cached = last[cacheKey(r, account: acc)], case .wg(let cachedServer, let cachedPeer, _, _) = cached,
              dialable(cached), trusted(cached, r, accounts, providers), !used.contains(serverKey(r, cached)) else { return nil }
        let offered: [Server]
        do {
            offered = try await p.servers(r.loc, acc, limit: 10, opts: opts)
        } catch let e as AuthError { throw e }
        catch is CancellationError { throw CancellationError() }
        catch {
            if nordTimeout(error), p.id == "nord", r.loc.group == nil || r.loc.group == "legacy_standard",
               Nord.tech(r.loc) == "wireguard_udp", cachedPeer.hopEntry == nil, Catalog.Entry.publicIPv4(cachedServer.ip),
               dialable(cached), p.suits(cachedServer, opts: opts) {
                throw error
            }
            return nil
        }
        do {
            guard let server = offered.first(where: { serverId($0) == serverId(cachedServer) }) else { return nil }
            var loc = r.loc
            loc.pinned = server
            let link = try await p.connect(loc, acc, opts: opts)
            return dialable(link) && trusted(link, r, accounts, providers) && disguised(opts, r, link) ? link : nil
        } catch let e as AuthError { throw e }
        catch is CancellationError { throw CancellationError() }
        catch { return nil }
    }

    private static func fresh(_ r: Route, _ accounts: [String: String], _ last: [String: Link], _ used: Set<String>,
                              _ avoid: Set<String>, _ opts: [String: String], _ providers: (String) -> (any Provider)?) async throws -> Link {
        guard let p = providers(r.loc.provider) else { throw Fail("Unknown provider \(r.loc.provider)") }
        guard let acc = accounts[p.id] else { throw AuthError("Sign in to \(p.name) for \(r.name)") }
        let pinned = r.loc.pinned
        // Automatic is asked for as the protocol it has come to: WireGuard, or OpenVPN TCP once the network blocked it.
        let asked = AutoProtocol.resolved(r)
        let l: Link
        do {
            do {
                if let previous = try await again(p, r, acc, last, used, accounts, opts, providers) { l = previous }
                else { l = try await p.connect(asked, acc, opts: opts) }
            } catch is Catalog.Gone where pinned != nil {
                // A pinned server left out of one readable list is looked up once more before it is called gone: one
                // answer from a provider's list (a cache caught mid-update) is not proof, and the conclusion blocks
                // the route for the rest of the session. Only a second `Gone` blocks; anything else it throws goes
                // through the branches below, as that answer would have (Android 09cdf0d).
                l = try await p.connect(asked, acc, opts: opts)
            }
        } catch let e as AuthError {
            throw e
        } catch is CancellationError {
            throw CancellationError()
        } catch let e as Catalog.Damaged {
            // Not an outage: no cached tunnel stands in, and the message says what to do.
            throw e
        } catch let e as Catalog.Gone {
            // Nor is a pinned server the provider just said it no longer has.
            throw e
        } catch let e as Catalog.UnusableKey {
            throw e
        } catch let e as KeyNotReady {
            // No cached tunnel stands in either: it would run without the quantum-safe key.
            throw e
        } catch let e as Unsupported {
            // Nor for a protocol the sign-in can't serve: a WireGuard tunnel would not be what the route asked for.
            throw e
        } catch {
            guard !(p.id == "mullvad" && pinned == nil && opts["owned"] == "on"),
                  let cached = last[cacheKey(r, account: acc)], (pinned != nil || r.loc.group == Nord.dedicatedIp || !avoid.contains(serverKey(r, cached))), dialable(cached), !hopped(cached), trusted(cached, r, accounts, providers), disguised(opts, r, cached), AutoProtocol.matches(r, cached) else {
                if let pin = pinned {
                    if error is Fail, Nord.needsGroupCheck(r.loc) { throw error }
                    throw Fail("\(r.name): \(pin.name) is unreachable")
                }
                throw error
            }
            l = cached
        }
        guard dialable(l) else { throw Fail("\(r.name): \(l.server.name) has no address to connect to") }
        if pinned != nil || !used.contains("\(p.id)|\(serverId(l.server))") { return l }
        // The best server is taken by another route: any other server of the location will do, else share this one.
        var other: Link?
        do {
            let servers = try await p.servers(asked, acc, limit: 10, opts: opts)
            if let server = servers.first(where: { !used.contains("\(p.id)|\(serverId($0))") }) {
                var loc = asked
                loc.pinned = server
                let candidate = try await p.connect(loc, acc, opts: opts)
                if dialable(candidate), disguised(opts, r, candidate) { other = candidate }
            }
        } catch let error as AuthError { throw error }
        catch is CancellationError { throw CancellationError() }
        catch { try Task.checkCancellation() }
        try Task.checkCancellation()
        return other ?? l
    }
}

private extension Dictionary {
    nonisolated func mapValuesWithKey<T>(_ transform: (Key, Value) -> T) -> [Key: T] {
        Dictionary<Key, T>(uniqueKeysWithValues: map { ($0.key, transform($0.key, $0.value)) })
    }
}
