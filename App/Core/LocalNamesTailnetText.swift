/// Presentation for the dormant tailnet section. The report supplies the rows, including entries
/// that never become effective rules. The effective rules supply what actually answers each name.
nonisolated struct LocalNamesTailnetText {
    struct Row: Identifiable {
        enum State {
            case applied, configured, unused, notWorking, waitingForSignIn
        }

        let id: String
        let detail: String
        let state: State

        var displayName: String? = nil

        var title: String { displayName ?? (id == "." ? "All DNS names (.)" : id) }
        var warning: Bool { state == .notWorking || state == .waitingForSignIn }
    }

    let switchOn: Bool
    let switchEnabled: Bool
    let switchDetail: String
    let rows: [Row]
    let summary: String?
    let footer: String?

    init(report: TsDns?, effective: [DnsRules.EffectiveRule], homeThroughTailscale: Bool,
         useTailnetRules: Bool, signInWanted: Bool, vpnPhase: Snapshot.Phase, tailscaleStatus: TailscaleStatus?, netbirdHome: Home? = nil) {
        switchOn = homeThroughTailscale && useTailnetRules
        switchEnabled = homeThroughTailscale
        switchDetail = homeThroughTailscale
            ? "Set by your tailnet's admin. Read here, changed in Tailscale"
            : "Off while Home through Tailscale is off"

        let status = TsDns.status(report)
        guard let report else {
            rows = []
            summary = nil
            footer = "Not read from Tailscale yet."
            return
        }
        guard !report.routes.isEmpty else {
            rows = []
            summary = nil
            footer = "Your tailnet hasn't set any."
            return
        }

        let inactiveReason: String? = if !homeThroughTailscale {
            "Not used while Home through Tailscale is off"
        } else if !useTailnetRules {
            "Not used while Use your tailnet's rules is off"
        } else {
            nil
        }
        let official = TsDns.sameServer(configured: nil, reported: report.controlURL)
        let pending = Self.pendingReason(vpnPhase: vpnPhase, tailscaleStatus: tailscaleStatus)
        rows = report.routes.sorted { $0.names < $1.names }.map { route in
            if inactiveReason == nil, let netbirdHome,
               DnsRules.netbirdAnswersFirst(route.names, netbirdHome,
                                            tailnet: Compiler.tailnetDomains(netbirdHome, suffix: Compiler.tsSuffix(Compiler.trustedStoredSuffix(netbirdHome)))) {
                return Row(id: route.names, detail: LocalNamesNetbirdText.already, state: .unused)
            }
            // The compiler sends official ts.net names to Tailscale before the list of effective rules.
            let builtInResolver = official && route.servers.isEmpty && Sites.under(route.names, "ts.net")
            return Self.row(for: route.names, effective: effective, status: status, signInWanted: signInWanted,
                            inactiveReason: inactiveReason, builtInResolver: builtInResolver, pending: pending)
        }

        let count = rows.count
        let total = "\(count) \(count == 1 ? "rule" : "rules") from your tailnet"
        let notWorking = rows.filter(\.warning).count
        let notUsed = rows.filter { $0.state == .unused }.count
        let waiting = rows.contains { $0.state == .waitingForSignIn }
        if inactiveReason != nil {
            summary = total + ", not used"
        } else {
            var counts = [total]
            if notWorking > 0 { counts.append("\(notWorking) not working") }
            if notUsed > 0 && !waiting { counts.append("\(notUsed) not used") }
            summary = counts.joined(separator: ", ")
        }
        footer = waiting ? "Waiting for Tailscale to sign in again. Until then these names are refused." : nil
    }

    private static func row(for names: String, effective: [DnsRules.EffectiveRule], status: TsDns.Status,
                            signInWanted: Bool, inactiveReason: String?, builtInResolver: Bool, pending: String?) -> Row {
        if let inactiveReason { return Row(id: names, detail: inactiveReason, state: .unused) }
        if names == "." {
            return Row(id: names, detail: "Not applied: unbraid doesn't override all DNS", state: .unused)
        }

        // Match a tailnet action exactly. A parent tailnet rule does not make an excluded child applied.
        let action = effective.first {
            guard $0.names == names else { return false }
            if case .manual = $0.action { return false }
            return true
        }?.action ?? (builtInResolver ? .tailnetResolver : nil)

        /// The resolver and how it is reached, then the state. it never says a server answered a
        /// name, because nothing here has seen one answered.
        func answered(_ resolver: String) -> Row {
            Row(id: names, detail: "\(resolver) · \(pending ?? "Applied")",
                state: pending == nil ? .applied : .configured)
        }

        switch action {
        case .tailnetResolver:
            return answered("Tailscale")
        case .tailnet(let server):
            return answered("\(server) through Tailscale")
        case .defaultTunnel(let server):
            return answered("\(server) through the default VPN route")
        case .refuse:
            if TsDns.isReverse(names) {
                return Row(id: names, detail: "Not working: reverse DNS isn't supported", state: .notWorking)
            }
            if status == .unconfirmed {
                if signInWanted {
                    return Row(id: names, detail: "Refused until Tailscale signs in again", state: .waitingForSignIn)
                }
                return Row(id: names, detail: "Not working: Tailscale hasn't confirmed this rule", state: .notWorking)
            }
            return Row(id: names, detail: "Not working: no DNS server is available for this rule", state: .notWorking)
        case .manual, nil:
            if let manual = effective.first(where: {
                guard case .manual = $0.action else { return false }
                return Sites.under(names, $0.names)
            }) {
                return Row(id: names, detail: "Your rule for \(manual.names) is used instead", state: .unused)
            }
            return Row(id: names, detail: "Not applied", state: .unused)
        }
    }

    private static func pendingReason(vpnPhase: Snapshot.Phase, tailscaleStatus: TailscaleStatus?) -> String? {
        switch vpnPhase {
        case .off: return "VPN disconnected"
        case .connecting: return "VPN connecting"
        case .paused: return "VPN paused"
        case .on: break
        }
        switch tailscaleStatus {
        case .connected: return nil
        case .starting, nil: return "Tailscale starting"
        case .stopped: return "Tailscale stopped"
        case .signInNeeded: return "Tailscale sign-in needed"
        case .awaitingApproval: return "Tailscale approval needed"
        case .unknown: return "Tailscale status unavailable"
        }
    }
}
