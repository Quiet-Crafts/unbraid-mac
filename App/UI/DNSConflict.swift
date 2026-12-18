nonisolated enum DNSConflict: Equatable, Sendable {
    case none, tailscale, other

    // Tunnel/Platform.swift installs the engine's DNS addresses. These are the DNS peers of
    // the compiler's /30 and /126, including the engine's own listener for built-in Tailscale DNS.
    static let unbraidServers: Set<String> = ["172.19.0.2", "fdfe:dcba:9876::2"]

    struct Resolver: Equatable, Sendable {
        let server: String
        let order: UInt32
        var matchDomain: String? = nil
        var interfaceIndex: UInt32 = 0
        var isScoped = false

        var answersOrdinaryLookups: Bool {
            let domain = matchDomain ?? ""
            return !isScoped && (domain.isEmpty || domain == ".")
        }
    }

    struct Reading: Equatable, Sendable {
        let generation: UInt64
        let resolvers: [Resolver]
    }

    static func decide(_ orderedResolvers: [Resolver], ownServers: Set<String>, connected: Bool) -> Self {
        guard connected, let first = orderedResolvers.first(where: \.answersOrdinaryLookups),
              !ownServers.contains(first.server) else { return .none }
        return first.server == "100.100.100.100" ? .tailscale : .other
    }

    struct Confirmation {
        private var pending: Reading?
        private var since: ContinuousClock.Instant?
        /// The warning already shown: kept while the same conflict persists, so an unrelated DNS change doesn't
        /// hide it for a tick and repeat the VoiceOver announcement.
        private var confirmed: DNSConflict?

        mutating func observe(_ reading: Reading?, connected: Bool, now: ContinuousClock.Instant) -> DNSConflict {
            let decision = DNSConflict.decide(reading?.resolvers ?? [], ownServers: DNSConflict.unbraidServers,
                                              connected: connected)
            if decision == .none {
                self = Confirmation()
                return .none
            }
            if decision == confirmed { return decision }
            if reading == pending, let since {
                guard now - since >= .seconds(3) else { return .none }
                confirmed = decision
                return decision
            }
            pending = reading
            since = now
            return .none
        }
    }

    var text: String? {
        switch self {
        case .none:
            nil
        case .tailscale:
            "Your Mac is using the Tailscale app for DNS. Local names and website rules may not work, and DNS lookups bypass your routes. Apps still use their routes. Quit the Tailscale app or turn off “Use Tailscale DNS Settings” in its settings."
        case .other:
            "Your Mac is using another DNS service. Local names and website rules may not work, and DNS lookups bypass your routes. Apps still use their routes. Turn off DNS in the other VPN or DNS app, or quit it."
        }
    }
}
