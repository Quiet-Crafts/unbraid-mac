import SwiftUI

/// NordVPN server groups, as the picker and the route details name them.
nonisolated let nordGroups: [(key: String?, label: String)] = [
    (nil, "Standard"), ("legacy_p2p", "P2P"), ("legacy_dedicated_ip", "Dedicated IP"), ("legacy_double_vpn", "Double VPN"), ("legacy_onion_over_vpn", "Onion"),
]

/// The saved Via, if any, followed by the exit details or the kind of own server.
/// `tcp`: the Automatic routes now on OpenVPN TCP (`VpnState.autoTcp`). `routes`: the setup's, to name a Via entry.
func place(_ r: Route, _ live: [String: Server], tcp: [String] = [], routes: [Route] = [], name: String? = nil, shadowsocks: [String] = []) -> String {
    let details = placeOnly(r, live, tcp: tcp, shadowsocks: shadowsocks.contains(r.id))
    guard r.via != nil || r.viaNative else { return details }
    return RouteText.line(name ?? r.name, route: r, routes: routes) + " · " + details
}

nonisolated enum RouteText {
    /// Routes whose installed tunnel really runs behind a Shadowsocks hop: the setup is in Shadowsocks mode for the route's
    /// provider and its installed link carries the hop. A route held back (blocked, or no link yet) or left on a plain
    /// tunnel is not in it, so the words never promise a disguise that isn't there.
    static func shadowsocks(_ input: Compiler.Input?, blocked: [String: String]) -> [String] {
        guard let input else { return [] }
        // The routes the compiler builds a tunnel for: active (apps, sites or default use them) and not held back.
        let built = Compiler.gated(input)
        return built.setup.activeRoutes(tailnet: built.websiteDomain).filter { r in
            guard !r.imported, blocked[r.id] == nil, !built.blocked.contains(r.id), input.setup.disguiseMode(r.loc.provider) == .shadowsocks,
                  case .wg(_, let peer, _, _)? = built.links[r.id] else { return false }
            return peer.hasInstalledDisguise(.shadowsocks)
        }.map(\.id).sorted()
    }

    static func line(_ base: String, route: Route?, routes: [Route], compact: Bool = false) -> String {
        guard let route else { return base }
        guard let id = route.via else { return route.viaNative ? base + " · Via needs attention" : base }
        guard let entry = routes.first(where: { $0.id == id }) else { return base + " · " + ViaField.removedTitle }
        let code = entry.loc.countryCode?.nilIfEmpty?.uppercased()
        let name = compact ? code ?? entry.name : entry.name
        return base + " via \(name)" + (route.viaNative ? ", one tunnel" : "")
    }
}

nonisolated struct ViaField {
    static let straightTitle = "Straight to the server"
    static let removedTitle = "Entry route removed"
    private static let chooseAgain = "Choose another entry or choose \(straightTitle)"
    let title: String
    let problem: String?
    let straight: Bool

    init(_ choice: ViaChoice, setup: Setup, pending: Route?) {
        straight = choice.entry == nil && !choice.native
        if straight {
            title = Self.straightTitle
            problem = nil
        } else if let id = choice.entry {
            if let entry = setup.route(id) {
                title = Self.entryLabel(entry, setup: setup, excluding: pending?.id) + (choice.native ? ", one tunnel" : "")
                problem = Self.problem(choice, setup: setup, pending: pending)
            } else {
                title = Self.removedTitle
                problem = Self.chooseAgain
            }
        } else {
            title = "Choose an entry route"
            problem = Self.problem(choice, setup: setup, pending: pending) ?? Self.chooseAgain
        }
    }

    static func entryLabel(_ entry: Route, setup: Setup, excluding exitID: String?) -> String {
        let label = setup.label(entry.id)
        let matches = setup.routes.filter {
            $0.id != entry.id && $0.id != exitID && $0.via == nil && !$0.meshExit && setup.label($0.id) == label
        }
        guard !matches.isEmpty else { return label }
        let qualified = "\(label) · \(entry.source)"
        return matches.contains { $0.source == entry.source } ? "\(qualified) · \(entry.id)" : qualified
    }

    static func problem(_ choice: ViaChoice, setup: Setup, pending: Route?) -> String? {
        guard var pending, setup.route(pending.id) != nil else { return nil }
        (pending.via, pending.viaNative) = (choice.entry, choice.native)
        return setup.viaProblemReplacing(pending)
    }
}

private func placeOnly(_ r: Route, _ live: [String: Server], tcp: [String], shadowsocks: Bool = false) -> String {
    if let own = r.ownPlace { return own }
    let nord = r.loc.provider == "nord"
    let city = r.loc.pinName ?? r.loc.city ?? live[r.id]?.city.nilIfEmpty ?? "Fastest"
    let country = r.customName != nil && r.loc.country != city ? r.loc.country : nil
    let tech: String? = nord ? ["openvpn_udp": "OpenVPN", "openvpn_tcp": "OpenVPN TCP"][Nord.tech(r.loc)] : AutoProtocol.label(r, onTcp: tcp, running: live[r.id] != nil)
    return [r.source, nord ? nordGroups.first { $0.key != nil && $0.key == r.loc.group }?.label : nil, country, city, tech, shadowsocks ? "through Shadowsocks" : nil].compactMap { $0 }.joined(separator: " · ")
}


/// The default's visible installed apps and remembered assignments, from one known catalogue.
nonisolated struct DefaultRouteAppCount: Equatable {
    let installed: Int
    let chosen: Int
    let missing: Int

    init?(_ apps: [AppInfo], in setup: Setup, loaded: Bool) {
        guard loaded else { return nil }
        var installed = 0, chosen = 0, missing = 0
        for app in apps where setup.routeOf(app.id) == setup.defaultRoute {
            let explicit = setup.apps[app.id] != nil
            if app.missing {
                if explicit { missing += 1 }
            } else if explicit || !app.system {
                installed += 1
                if explicit { chosen += 1 }
            }
        }
        self.installed = installed
        self.chosen = chosen
        self.missing = missing
    }

    var breakdown: String {
        let inherited = installed - chosen
        return "\(installed) installed app\(installed == 1 ? "" : "s") · \(chosen) chose this route · \(inherited) follow\(inherited == 1 ? "s" : "") the default"
    }

    var missingText: String? {
        guard missing > 0 else { return nil }
        if missing == 1 { return "1 app isn’t installed on this Mac" }
        return "\(missing) apps aren’t installed on this Mac"
    }

    static func badge(_ count: Self?, sites: Int) -> String? {
        if let count { return sites == 0 ? "\(count.installed)" : "\(count.installed) · \(sites)" }
        return sites == 0 ? nil : Snapshot.websites(sites)
    }

    static func detail(_ count: Self?, sites: Int) -> [String] {
        [count?.breakdown, count?.missingText, sites > 0 ? Snapshot.websites(sites) : nil].compactMap { $0 }
    }
}

nonisolated enum HomeNetwork: Equatable {
    case tailscale(subnets: [String], domain: String?)
    case wireGuard(host: String, networks: [String])
    case netbird(NbPicker.HomeRow)
}

/// The home card's second line. It never says "from every app": one left outside unbraid doesn't use these networks.
func homeSubtitle(rows: Int) -> String? { rows == 2 ? "Tailscale and WireGuard" : nil }

/// A WireGuard home has its own private networks, even when Tailscale is also on.
func homeRows(home: Home, netbird: NbPicker.HomeRow? = nil) -> [HomeNetwork] {
    var rows: [HomeNetwork] = []
    if home.tailscale {
        let domain = Compiler.tsSuffix(Compiler.trustedStoredSuffix(home))
        rows.append(.tailscale(subnets: home.subnets, domain: domain))
    }
    if let peer = home.wg {
        rows.append(.wireGuard(host: peer.endpointHost, networks: Compiler.homeCidrs(peer)))
    }
    if let netbird { rows.append(.netbird(netbird)) }
    return rows
}

#if !UNBRAID_TESTS
/// The separate action beneath the Home card always belongs to Tailscale.
struct HomeRow: View {
    private let model = AppModel.shared
    @State private var asking = false

    var body: some View {
        let h = model.setup.home
        let v = model.vpn.state
        // A Headscale's own tailnet domain waits for the user's yes (Store.acceptTsSuffix): asked here, where the tailnet
        // shows, as well as in Settings, so names under it don't just stop working unexplained.
        let offered = h.tailscale ? model.store.tsSuffixOffered : nil
        HStack(spacing: 12) {
            Image(systemName: "network").foregroundStyle(Ink.dim).frame(width: Measure.rowIcon)
            Text("Tailscale").font(.heading)
            Spacer()
            if let url = v.tsLoginUrl {
                TailscaleSignIn(url: url)
            } else if offered != nil {
                Button("Tailnet Domain…") { asking = true }.controlSize(.small)
            }
        }
        .confirmationDialog("Use “\(offered ?? "")” for tailnet names?", isPresented: $asking, titleVisibility: .visible, presenting: offered) { domain in
            Button("Use Domain") { model.store.acceptTsSuffix(domain) }
            Button("Not Now", role: .cancel) {}
        } message: { _ in
            Text("Your control server names your tailnet’s devices under this domain. Once used, every app’s lookups of names under it go to your tailnet. Use it only if the domain is your tailnet’s.")
        }
    }
}

func homeStatus(_ v: VpnState, home: Home) -> (String, Bool) {
    guard v.phase == .on else { return ("Off", false) }
    switch TailscaleStatus(v.tsState) {
    case .connected: return ("Connected", true)
    case .signInNeeded: return ("Sign-in needed", false)
    case .awaitingApproval: return (TsLogin.approvalText(home), false)
    case .starting, nil: return ("Starting", false)
    case .stopped: return ("Stopped", false)
    case .unknown: return ("Status unavailable", false)
    }
}

extension VpnState {
    /// The route's health now (`RouteHealth`); nil while not connected.
    func health(_ id: String) -> RouteHealth? { RouteHealth(id, phase: phase, silent: silent, blocked: blocked) }
}

#endif

extension WgPeer {
    /// The endpoint's host for display: before the port's colon, an IPv6 address without its brackets.
    var endpointHost: String {
        String(endpoint[..<(endpoint.lastIndex(of: ":") ?? endpoint.endIndex)]).trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
    }
}
