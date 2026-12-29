/// The route cell's tooltip and VoiceOver value, alongside the status used to draw it. `rules` are this Mac's local DNS
/// rules when the caller has them: the cell supplies none today, so what the table says now stays exactly as it is.
nonisolated struct AppsTableRouteText {
    let unapplied: Bool
    let reason: String?
    let tooltip: String?
    let accessibilityValue: String

    init(app: String, site: Bool, current: String?, savedRoute: String?, label: String, rules: [DnsRule] = [],
         in setup: Setup) {
        let unapplied = site && setup.sites[app] != nil && !Sites.isApplied(app, in: setup)
        // with the rules supplied, a name a local rule matches or a local name itself is said in
        // the simplest words, and never as a server that answered. Anything else keeps its own sentence.
        let local = unapplied && !rules.isEmpty
            ? LocalNamesWording.reason(Sites.inactiveReason(app, in: setup, rules: rules))
            : nil
        let reason = unapplied ? local ?? Sites.notApplied(app, in: setup) : nil
        self.unapplied = unapplied
        self.reason = reason
        tooltip = savedRoute.map { "Direct, \($0) (saved choice)" }
            ?? (unapplied ? reason : site ? "This website's route, in apps that pass through unbraid" : current == nil ? "Follows the default route" : current == setup.defaultRoute ? "Chosen: stays on this route if the default changes" : "Its own route")
        accessibilityValue = savedRoute.map { "\(label), \($0) (saved choice)" }
            ?? (unapplied ? "\(label), not applied" : current == nil ? "\(label), default" : label)
    }
}

/// The words for a saved website rule that local names keep from applying: the simplest thing
/// that is true. Nothing in the app has seen a lookup answered, so nothing here says a server did, and neither sentence
/// claims protection applied.
nonisolated enum LocalNamesWording {
    /// One of this Mac's local DNS rules matches the name before the website's own rule can (Android `Sites.off`,
    /// `By.RULE`, with its explanation and the answering ending left out).
    static let ruleMatches = "A local DNS rule matches this name"

    /// The name is one of the local network's own, or this Mac's, which unbraid leaves to them, so a website rule never
    /// applies to it (Android `Sites.off`, `By.LOCAL`, said the same short way).
    static let notApplied = "Not applied to local names"

    /// What to say for `inactive`, or nil when the name is not one of the local network's own: a tailnet name, an address
    /// lookup or the internet's own infrastructure keeps the caller's sentence, which says what it is without claiming an
    /// answer (`Sites.notApplied`).
    static func reason(_ inactive: Sites.InactiveReason?) -> String? {
        guard let inactive else { return nil }
        switch inactive {
        case .dnsRule: return ruleMatches
        case .ownNetwork(.device), .ownNetwork(.thisMac): return notApplied
        case .ownNetwork: return nil
        }
    }
}
