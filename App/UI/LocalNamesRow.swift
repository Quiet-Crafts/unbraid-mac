/// Home access also offers saved rules after the last Home tunnel is removed.
nonisolated struct LocalNamesGate: Equatable, Sendable {
    let showsManualRules: Bool

    static let production = LocalNamesGate(showsManualRules: true)

    func isOffered(on pane: LocalNamesEntryText.Pane = .home, homeThroughTailscale: Bool,
                   homeThroughWireGuard: Bool = false, hasSavedRules: Bool = false) -> Bool {
        homeThroughTailscale || (pane == .home && showsManualRules && (homeThroughWireGuard || hasSavedRules))
    }

    func entry(_ text: LocalNamesEntryText, homeThroughTailscale: Bool, homeThroughWireGuard: Bool = false,
               hasSavedRules: Bool = false) -> LocalNamesEntryText? {
        isOffered(on: text.pane, homeThroughTailscale: homeThroughTailscale, homeThroughWireGuard: homeThroughWireGuard,
                  hasSavedRules: hasSavedRules) ? text : nil
    }
}

/// The Settings row that opens the Local names page (`A/ui/LocalNames.kt:312-327` for the line and
/// `SettingsScreen.kt:666,687` for the two places it sits). The optional caption summarizes the manual rules.
nonisolated struct LocalNamesEntryText: Equatable {
    /// The pane the row is on: it is also where the page's Back goes (`LocalNamesPage.backTitle`).
    enum Pane: String, CaseIterable, Equatable {
        case home, tailscale

        var title: String {
            switch self {
            case .home: "Home access"
            case .tailscale: "Tailscale"
            }
        }

        /// The settings path value this pane's row pushes: told apart from a provider id by its prefix.
        var route: String { "local-names/" + rawValue }
    }

    let pane: Pane
    let caption: String

    var title: String { "Local names" }

    /// What the page's Back button says: "Back to Home access" or "Back to Tailscale".
    var backTitle: String { pane.title }

    var route: String { pane.route }

    var accessibilityLabel: String { "\(title), \(caption)" }

    init(pane: Pane, rules: [DnsRule], setup: Setup, phase: Snapshot.Phase, tailscaleStatus: TailscaleStatus?,
         effective: [DnsRules.EffectiveRule] = [], useTailnetRules: Bool = false, netbirdSupported: Bool = Setup.netbirdSupported) {
        self.pane = pane
        caption = LocalNamesText(rules: rules, setup: setup, phase: phase, tailscaleStatus: tailscaleStatus,
                                 effective: effective, useTailnetRules: useTailnetRules, netbirdSupported: netbirdSupported).summary
    }

    /// The pane a settings path value came from, or nil when it isn't a Local names route.
    static func pane(route: String) -> Pane? {
        Pane.allCases.first { $0.route == route }
    }
}
