import Foundation

nonisolated struct LocalNamesNetbirdText {
    typealias Row = LocalNamesTailnetText.Row
    static let title = "From your NetBird network"
    static let toggle = "Use your NetBird network’s rules"
    static let setupTitle = "Set up Tailscale, NetBird or a home WireGuard tunnel first"
    static let already = "Not applied: NetBird answers these names itself"
    static let refused = "Refused until you sign in to NetBird again"
    static let connects = "Refused until NetBird connects"
    static let emptyManual = "Add one so names like printer.lan are answered at home, through Tailscale, NetBird or your home WireGuard tunnel."
    static let pageNote = "Tailscale and NetBird answer their own domains first. For other names your rules come before theirs. When unbraid handles a lookup, these rules take priority over the DNS filter, even for apps set to Direct. If the tunnel your rule needs is off, unbraid refuses the lookup. Rules from Tailscale or NetBird aren't used while you don't reach that network. Blocked websites stay blocked. If another app handles the Mac's DNS, these rules may not apply. While unbraid is paused, your Mac won't use these rules. They'll work again when you resume."

    let switchOn: Bool
    let switchEnabled: Bool
    let switchDetail: String
    let rows: [Row]
    let summary: String?
    let footer: String?

    init(setup: Setup, phase: Snapshot.Phase, status: NbStatus?, tailnetReport: TsDns? = nil,
         tailnet: [DnsRules.EffectiveRule] = [], hasDefaultTunnel: Bool = false) {
        switchEnabled = setup.home.netbird
        switchOn = setup.home.netbird && setup.prefs.netbirdDns
        switchDetail = setup.home.netbird ? "Change them in the NetBird dashboard" : "Off while Reach your NetBird network is off"

        let suffix = Sites.tailnet(of: setup)
        let domains = Compiler.tailnetDomains(setup.home, suffix: suffix)
        let carved = Compiler.tsSuffix(tailnetReport?.magicDNSSuffix).flatMap { domains.contains($0) ? nil : $0 }
        let tailscale = tailnet.filter { if case .manual = $0.action { return false }; return true }
        let effective = DnsRules.netbirdResolverRules(setup, manual: setup.prefs.dnsRules, tailnet: tailscale,
                                                      carved: carved, hasDefaultTunnel: hasDefaultTunnel)
        let reports = DnsRules.netbirdReports(setup)
        var seen = Set<String>()
        rows = setup.home.nbDns.compactMap { route in
            let title = Self.title(for: route.names)
            let id = (route.servers.isEmpty ? "=" : "") + title
            guard seen.insert(id).inserted else { return nil }
            let (detail, state) = Self.line(route, setup: setup, phase: phase, status: status, domains: domains,
                                            tailscale: tailscale, carved: carved, effective: effective, reports: reports)
            return Row(id: id, detail: detail, state: state, displayName: title)
        }
        if rows.isEmpty {
            summary = nil
            footer = status?.running == true
                ? "Your NetBird network hasn’t set any for particular domains. unbraid doesn’t override all DNS."
                : "None known. They are read while NetBird is connected."
        } else {
            let count = rows.count
            let unused = rows.filter { !$0.detail.hasPrefix("Answered by ") }.count
            summary = switchOn ? "\(count) \(count == 1 ? "rule" : "rules") from your NetBird network, " +
                (unused == 0 ? "all used" : "\(unused) not used") : nil
            footer = nil
        }
    }

    private static let tooMany = "Not applied: your network has more than \(ConfigVet.maxTailnetNames) rules. Its names may go to your Mac's usual DNS server instead"

    private static func title(for names: String) -> String {
        names == "." ? "All DNS names (.)" : Backup.label(names, or: "Unknown name", 255)
    }

    static func liveState(phase: Snapshot.Phase, status: NbStatus?) -> (String, Bool) {
        if phase != .on { return ("Applied when unbraid is on", false) }
        if status?.needsLogin == true { return (refused, true) }
        if status?.retrying == true { return ("NetBird can't reach its server yet, these names won't resolve", true) }
        if status == nil || status?.state == "starting" { return ("NetBird is starting", false) }
        return status?.running == true ? ("Applied", false) : ("NetBird is off, these names won't resolve", true)
    }

    static func editNote(phase: Snapshot.Phase, home: Home, status: NbStatus?) -> String? {
        guard phase == .on else { return nil }
        if NbPicker.signIn(home: home, status: status, hasExit: false) == .refused { return refused }
        let (line, warning) = liveState(phase: phase, status: status)
        return warning ? line : nil
    }

    static func reaches(_ server: String, status: NbStatus?) -> Bool {
        Compiler.isPrivate(server) && (status?.running != true || status?.networks.all.contains { Compiler.within(server, $0) } == true)
    }

    static func owns(_ names: String, setup: Setup) -> Bool {
        DnsRules.netbirdAnswersFirst(names, setup.home,
                                    tailnet: Compiler.tailnetDomains(setup.home, suffix: Sites.tailnet(of: setup)))
    }

    private static func line(_ route: TsDns.Route, setup: Setup, phase: Snapshot.Phase, status: NbStatus?,
                             domains: [String], tailscale: [DnsRules.EffectiveRule], carved: String?,
                             effective: [DnsRules.EffectiveRule], reports: [TsDns.Route]) -> (String, Row.State) {
        let names = route.names.hasPrefix("*.") ? String(route.names.dropFirst(2)) : route.names
        if !setup.home.netbird { return ("Not used while Reach your NetBird network is off", .unused) }
        if !setup.prefs.netbirdDns { return ("Not used: the switch is off", .unused) }
        if TsDns.isReverse(names) { return ("Not supported: reverse lookups for these addresses are refused", .notWorking) }
        if route.names == "." { return ("Not applied: unbraid doesn't override all DNS", .unused) }
        if !route.applies || Sites.shared(names) { return ("Not applied: many unrelated websites share this ending", .unused) }
        if !route.servers.isEmpty, DnsRules.netbirdAnswersFirst(names, setup.home, tailnet: domains) { return (already, .unused) }
        if setup.home.tailscale, domains.contains(where: { Sites.under(names, $0) }) {
            return ("Not applied: your tailnet's names are answered through Tailscale already", .unused)
        }
        if let own = DnsRules.covering(names, rules: setup.prefs.dnsRules) {
            return ("Your rule for \(title(for: own.names)) is used instead", .unused)
        }
        if let ts = tailscale.first(where: { Sites.under(names, $0.names) }), carved.map({ Sites.under(names, $0) }) != true {
            return ("Your tailnet's rule for \(title(for: ts.names)) is used instead", .unused)
        }
        if NbPicker.signIn(home: setup.home, status: status, hasExit: false) == .refused { return (refused, .waitingForSignIn) }
        if setup.home.nbRefused { return (connects, .notWorking) }

        func answered(_ resolver: String) -> (String, Row.State) {
            let (line, warning) = liveState(phase: phase, status: status)
            return ("Answered by \(resolver) · \(line)", warning ? .notWorking : status?.running == true && phase == .on ? .applied : .configured)
        }

        let record: DnsRules.EffectiveRule.Record? = route.servers.isEmpty ? (names == route.names ? .exact : .wildcard) : nil
        let action = effective.first { $0.names == names && $0.record == record }?.action
        // Left out of a report longer than a configuration takes.
        if action == nil, reports.contains(route) { return (tooMany, .notWorking) }
        switch action {
        case .tailnetResolver: return answered("NetBird")
        case .manual(let rule):
            if !reaches(rule.server, status: status) {
                return ("These names won't resolve: \(rule.server) isn't reached through NetBird", .notWorking)
            }
            return answered(rule.server)
        case .defaultTunnel(let server):
            let route = setup.label(setup.defaultRoute)
            let state = phase == .on ? "" : " · Applied when unbraid is on"
            return ("Answered by \(server) · asked through \(route)\(state)", phase == .on ? .applied : .configured)
        default:
            let reason: String
            if let resolver = route.servers.first, !resolver.tailnet, let ip = DnsRules.server(address(resolver)), !Compiler.isPrivate(ip) {
                switch setup.defaultRoute {
                case DIRECT: reason = "your default route is Direct"
                case BLOCK: reason = "your default route is Block"
                default: reason = "\(setup.label(setup.defaultRoute)) has no tunnel right now"
                }
            } else {
                reason = "unbraid can't use this kind of server"
            }
            return ("These names won't resolve: " + reason, .notWorking)
        }
    }

    private static func address(_ server: TsDns.Server) -> String {
        server.addr.hasSuffix(":53") ? String(server.addr.dropLast(3)) : server.addr
    }
}
