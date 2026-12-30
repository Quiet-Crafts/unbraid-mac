/// Text for the Local names Settings page. The caller supplies the list and the observed tunnel state.
nonisolated struct LocalNamesText {
    struct Row {
        let rule: DnsRule
        let status: String
        let warning: Bool

        /// The rule's server and tunnel, then its state. the row never says a server answered,
        /// because nothing here has seen a lookup answered; the tunnel's state is what the row can stand behind.
        var detail: String {
            if status == LocalNamesNetbirdText.already { return status }
            return "\(rule.server) through \(LocalNamesText.tunnelName(rule.via)) · \(status)"
        }
    }

    let rows: [Row]
    let summary: String
    let needsTunnel: Bool
    let limit: String?

    var isEmpty: Bool { rows.isEmpty && !needsTunnel }
    var canAdd: Bool { !needsTunnel && limit == nil }

    let footer = """
        If you and your tailnet both have a rule for the same names, yours is used. When a tunnel is off, its names don't resolve: they never go to another server. These names skip unbraid's filter. Blocked websites stay blocked. Apps set to Direct are outside unbraid and use the Mac's DNS. While unbraid is paused, your Mac won't use these rules. They'll work again when you resume.
        """

    init(rules: [DnsRule], setup: Setup, phase: Snapshot.Phase, tailscaleStatus: TailscaleStatus?,
         effective: [DnsRules.EffectiveRule] = [], useTailnetRules: Bool = false,
         netbirdStatus: NbStatus? = nil, netbirdSupported: Bool = Setup.netbirdSupported) {
        let tunnels = LocalNamesDraft.tunnels(setup, netbirdSupported: netbirdSupported)
        needsTunnel = tunnels.isEmpty
        limit = rules.count >= DnsRules.max ? "You have \(DnsRules.max) rules. Delete one to add another." : nil
        rows = rules.map { rule in
            Self.row(rule, setup: setup, tunnels: tunnels, phase: phase, tailscaleStatus: tailscaleStatus,
                     netbird: netbirdStatus, netbirdSupported: netbirdSupported)
        }
        let tailnet = setup.home.tailscale && useTailnetRules ? effective.filter {
            if case .manual = $0.action { return false }
            return true
        } : []
        let starting = tailscaleStatus == nil || tailscaleStatus == .starting
        var warnings = 0
        if phase == .on {
            warnings = rows.filter { $0.warning && !(starting && $0.rule.via == .tailscale) }.count
            if !starting {
                warnings += tailnet.filter {
                    switch $0.action {
                    case .refuse: true
                    case .tailnet, .tailnetResolver: tailscaleStatus != .connected
                    case .defaultTunnel: setup.route(setup.defaultRoute)?.tsExit != nil && tailscaleStatus != .connected
                    case .manual: false
                    }
                }.count
            }
        }
        let counts = [
            rules.isEmpty ? nil : "\(rules.count) of yours",
            tailnet.isEmpty ? nil : "\(tailnet.count) from your tailnet",
            netbirdSupported && setup.home.netbirdReady && !setup.home.nbDns.isEmpty ? "\(setup.home.nbDns.count) from NetBird" : nil,
            warnings == 0 ? nil : "\(warnings) not working"
        ].compactMap { $0 }
        summary = counts.isEmpty ? "None yet" : counts.joined(separator: " · ")
    }

    static func tunnelName(_ via: DnsRule.Via) -> String {
        switch via {
        case .tailscale: "Tailscale"
        case .netbird: "NetBird"
        case .wireGuard: "Home WireGuard"
        }
    }

    /// Check only the chosen tunnel. Reuse the compiler's home ranges and include its WireGuard full-route case.
    static func reaches(_ address: String, via: DnsRule.Via, setup: Setup, netbird: NbStatus? = nil) -> Bool {
        guard let server = FilterServer.own(address) else { return false }
        var chosen = setup
        chosen.home.netbird = false
        switch via {
        case .netbird: return LocalNamesNetbirdText.reaches(server.address, status: netbird)
        case .tailscale:
            chosen.home.wg = nil
        case .wireGuard:
            chosen.home.tailscale = false
            if let peer = chosen.home.wg {
                let allowed = Set(peer.allowedIps.compactMap(Compiler.canonical))
                if allowed.contains("0.0.0.0/0") || ["0.0.0.0/1", "128.0.0.0/1"].allSatisfy(allowed.contains) { return true }
            }
        }
        return Compiler.homeVia(chosen, server) != nil
    }

    private static func row(_ rule: DnsRule, setup: Setup, tunnels: [DnsRule.Via],
                            phase: Snapshot.Phase, tailscaleStatus: TailscaleStatus?, netbird: NbStatus?, netbirdSupported: Bool) -> Row {
        if netbirdSupported, LocalNamesNetbirdText.owns(rule.names, setup: setup) {
            return Row(rule: rule, status: LocalNamesNetbirdText.already, warning: false)
        }
        let via = tunnelName(rule.via)
        let (status, warning) = switch (tunnels.contains(rule.via), reaches(rule.server, via: rule.via, setup: setup, netbird: netbird)) {
        case (false, _): ("\(via) isn't set up, these names won't resolve", true)
        case (_, false): ("Not applied: \(rule.server) isn't reached through \(via)", true)
        case _ where phase != .on: ("Applied when unbraid is on", false)
        case _ where rule.via == .netbird:
            NbPicker.signIn(home: setup.home, status: netbird, hasExit: false) == .refused
                ? (LocalNamesNetbirdText.refused, true) : LocalNamesNetbirdText.liveState(phase: phase, status: netbird)
        case _ where rule.via == .wireGuard || tailscaleStatus == .connected: ("Applied", false)
        case _ where tailscaleStatus == nil || tailscaleStatus == .starting: ("Tailscale is starting", false)
        default: ("Tailscale is off, these names won't resolve", true)
        }
        return Row(rule: rule, status: status, warning: warning)
    }
}

nonisolated struct LocalNamesFields {
    var names: String
    var server: String
    var via: DnsRule.Via
}

/// Form copy and changes for a single draft. The list passed to the page is authoritative for edits and duplicates.
nonisolated struct LocalNamesEditorText {
    let nameError: String?
    let nameHint: String
    let warning: String?
    let serverError: String?
    let options: [DnsRule.Via]
    let tunnelNote: String?
    let change: LocalNamesDraft.Change?
    let deletion: LocalNamesDraft.Change?
    let deleteWarning: String?

    var canSave: Bool {
        if case .changed = change { return true }
        return false
    }

    var saveError: String? {
        switch change {
        case .refused(.full): "You can keep up to \(DnsRules.max) rules."
        case .refused(.gone): Self.gone
        default: nil
        }
    }

    static let gone = "This rule is no longer in Your rules."

    init(draft: LocalNamesFields, before: DnsRule?, rules: [DnsRule], setup: Setup,
         phase: Snapshot.Phase, tailscaleStatus: TailscaleStatus?, report: TsDns? = nil,
         useTailnetRules: Bool = false, hasDefaultTunnel: Bool = false,
         netbirdStatus: NbStatus? = nil, netbirdSupported: Bool = Setup.netbirdSupported) {
        var current = setup
        current.prefs.dnsRules = rules
        let name = LocalNamesDraft.name(draft.names, in: current, editing: before?.names)
        var server = LocalNamesDraft.server(draft.server, name: draft.names, via: draft.via, in: current, before: before, netbirdSupported: netbirdSupported)
        if case .usable = name, case .usable(let address) = server,
           !(before?.server == address && before?.via == draft.via),
           !LocalNamesText.reaches(address, via: draft.via, setup: current, netbird: netbirdStatus) {
            server = .refused(.unreachable(draft.via))
        }
        nameError = if case .refused(let why) = name { Self.message(why) } else { nil }
        serverError = if case .refused(let why) = server { Self.message(why) } else { nil }
        if case .publicEnding(let ending)? = LocalNamesDraft.warning(draft.names) {
            nameHint = "Covers every name ending in .\(ending), including public websites."
            warning = "Every name ending in .\(ending) would be answered by this server. Use a longer ending, such as example.\(ending), unless that is what you want."
        } else {
            nameHint = if case .usable(let ending) = name { "Covers printer.\(ending) and nas.\(ending)" }
            else { "Covers printer.lan and nas.lan" }
            warning = nil
        }

        let available = LocalNamesDraft.tunnels(current, netbirdSupported: netbirdSupported)
        // Keep the original Tailscale and WireGuard choices when editing a saved rule.
        options = if let via = before?.via, via != .netbird, !available.contains(via) { available + [via] } else { available }
        if before != nil, case .usable(let names) = name {
            tunnelNote = if netbirdSupported, LocalNamesNetbirdText.owns(names, setup: setup) {
                LocalNamesNetbirdText.already
            } else if draft.via == .netbird, available.contains(.netbird) {
                LocalNamesNetbirdText.editNote(phase: phase, home: setup.home, status: netbirdStatus)
            } else { Self.editNote(via: draft.via, names: names, available: available, phase: phase, status: tailscaleStatus) }
        } else {
            tunnelNote = nil
        }

        deletion = before.map { LocalNamesDraft.removed($0, from: rules) }
        if let before, case .changed(let remaining) = deletion, useTailnetRules {
            deleteWarning = Self.takeoverWarning(for: before, remaining: remaining, home: setup.home,
                                                 report: report, hasDefaultTunnel: hasDefaultTunnel)
        } else {
            deleteWarning = nil
        }
        if let before, !rules.contains(before) {
            change = .refused(.gone)
        } else if case .usable(let names) = name, case .usable(let address) = server {
            let rule = DnsRule(names: names, server: address, via: draft.via)
            change = if let before { LocalNamesDraft.replaced(before, with: rule, in: rules) }
            else { LocalNamesDraft.added(rule, to: rules) }
        } else {
            change = nil
        }
    }

    private static func takeoverWarning(for rule: DnsRule, remaining: [DnsRule], home: Home,
                                        report: TsDns?, hasDefaultTunnel: Bool) -> String? {
        guard home.tailscale, let report, TsDns.sameServer(configured: home.tsControlUrl, reported: report.controlURL)
        else { return nil }
        let suffix = Compiler.trustedStoredSuffix(home)
        if Compiler.officialTs(home) && Sites.under(rule.names, "ts.net") { return nil }
        if let suffix, Sites.under(rule.names, suffix) { return nil }

        let after = DnsRules.effective(manual: remaining, tailnet: report, acceptedSuffix: suffix,
                                       hasDefaultTunnel: hasDefaultTunnel)
        func resolver(_ action: DnsRules.EffectiveRule.Action) -> String? {
            switch action {
            case .tailnetResolver: "Tailscale"
            case .tailnet(let server), .defaultTunnel(let server): server
            case .manual, .refuse: nil
            }
        }
        if let winner = after.first(where: { entry in
            Sites.under(rule.names, entry.names) && !(entry.excluding.map { Sites.under(rule.names, $0) } ?? false)
        }) {
            return resolver(winner.action).map { "Your tailnet's rule (\($0)) will be used instead." }
        }
        let children = after.filter { Sites.under($0.names, rule.names) && resolver($0.action) != nil }
            .sorted { $0.names < $1.names }
        if let child = children.first, children.count == 1, let server = resolver(child.action) {
            return "Your tailnet's rule for \(child.names) (\(server)) will be used instead."
        }
        guard !children.isEmpty else { return nil }
        return "Your tailnet's rules (\(children.map(\.names).joined(separator: ", "))) will be used instead."
    }

    private static func editNote(via: DnsRule.Via, names: String, available: [DnsRule.Via],
                                 phase: Snapshot.Phase, status: TailscaleStatus?) -> String? {
        if !available.contains(via) {
            return "\(LocalNamesText.tunnelName(via)) isn't set up. Names ending in \(names) won't resolve."
        }
        guard phase == .on, via == .tailscale, let status, status != .starting, status != .connected else { return nil }
        return "Tailscale is off. Names ending in \(names) won't resolve until it is on again."
    }

    private static func message(_ refusal: LocalNamesDraft.NameRefusal) -> String {
        switch refusal {
        case .spelling: "Use a name ending like lan or home.arpa"
        case .duplicate(let names): "You already have a rule for \(names). Edit that one instead."
        case .reserved(.root): "A rule for every name there is can't be made. Add a name ending, such as lan"
        case .reserved(.localhost): "This Mac's own names are never looked up, so no rule can answer them"
        case .reserved(.tailnet): "Your tailnet's names are answered through Tailscale already"
        case .reserved(.reverse): "A name under arpa is a lookup of an address, not a name a rule answers"
        }
    }

    private static func message(_ refusal: LocalNamesDraft.ServerRefusal) -> String {
        switch refusal {
        case .spelling: "Use an address like 192.168.1.1"
        case .unreachable(.tailscale): "Can't be reached through Tailscale. Use a server on your home network, or pick Home WireGuard."
        case .unreachable(.netbird): "Can't be reached through NetBird."
        case .unreachable(.wireGuard): "Can't be reached through Home WireGuard. Use a server on your home network."
        }
    }
}
