import Foundation

nonisolated extension DnsRules {
    private static let netbirdPeerDomains = ["netbird.cloud", "netbird.selfhosted"]

    /// Peer domains and the additional domain the user let this account answer.
    static func netbirdDomains(_ home: Home) -> [String] {
        guard home.netbird, home.netbirdReady else { return [] }
        let allowed = netbirdSuffix(home.nbSuffixAllowed)
        return netbirdPeerDomains + [allowed].compactMap { $0 }.filter { !netbirdPeerDomains.contains($0) }
    }

    private static func netbirdSuffix(_ raw: String?) -> String? {
        guard let name = Compiler.tsSuffix(raw), name.utf8.count <= 253,
              !Sites.shared(name), !Sites.under(name, "ts.net") else { return nil }
        return name
    }

    /// The domain whose names the current report may ask the user to enable.
    static func netbirdSuffixAsk(_ reported: String?, home: Home, tailnet: String? = nil) -> String? {
        guard let name = netbirdSuffix(reported), !netbirdPeerDomains.contains(where: { Sites.under(name, $0) }),
              name != Compiler.tsSuffix(tailnet), name != Compiler.trustedStoredSuffix(home) else { return nil }
        return name
    }

    /// Keep the approved domain available to turn off after the server reports a different one.
    static func netbirdSuffixChoices(_ reported: String?, home: Home, tailnet: String? = nil) -> [String] {
        let allowed = netbirdSuffix(home.nbSuffixAllowed)
        let current = netbirdSuffixAsk(reported, home: home, tailnet: tailnet)
        return [allowed, current == allowed ? nil : current].compactMap { $0 }
    }

    /// The management and sign-in hosts keep their own DNS paths.
    static func netbirdHosts(_ home: Home) -> [String] {
        Array(Set([home.nbManagementUrl.flatMap { URLComponents(string: $0)?.host }, home.nbSignInHost]
            .compactMap { $0?.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: ".")) }
            .filter { !$0.isEmpty })).sorted()
    }

    /// Whether NetBird's own peer lookup applies to this name.
    static func netbirdAnswers(_ name: String, _ home: Home) -> Bool {
        netbirdDomains(home).contains { Sites.under(name, $0) } && !netbirdHosts(home).contains(name)
    }

    /// The peer domain further inside answers first; the tailnet wins when both have the same one.
    static func netbirdAnswersFirst(_ name: String, _ home: Home, tailnet: [String]) -> Bool {
        guard netbirdAnswers(name, home) else { return false }
        let longest = netbirdDomains(home).filter { Sites.under(name, $0) }.map(\.count).max() ?? 0
        return !home.tailscale || !tailnet.contains { Sites.under(name, $0) && $0.count >= longest }
    }

    /// Usable report entries before applying the DNS switch or deciding which network answers.
    static func netbirdReports(_ setup: Setup) -> [TsDns.Route] {
        guard setup.home.netbird, setup.home.netbirdReady else { return [] }
        return setup.home.nbDns.filter { route in
            let wildcard = route.names.hasPrefix("*.")
            let name = wildcard ? String(route.names.dropFirst(2)) : route.names
            guard canonical(name) == name, !wildcard || route.servers.isEmpty else { return false }
            if TsDns.isReverse(name) { return !route.servers.isEmpty }
            return route.applies && refusal(name) == nil && !Sites.shares(name)
        }
    }

    /// Apply the user's rules and the tailnet's report before admitting a NetBird rule or record.
    static func netbirdResolverRules(_ setup: Setup, manual: [DnsRule], tailnet: [EffectiveRule],
                                     carved: String?, hasDefaultTunnel: Bool) -> [EffectiveRule] {
        guard setup.prefs.netbirdDns else { return [] }
        func base(_ route: TsDns.Route) -> String { route.names.hasPrefix("*.") ? String(route.names.dropFirst(2)) : route.names }
        func mine(_ name: String) -> Bool { manual.contains { Sites.under(name, $0.names) } }
        let reports = netbirdReports(setup)
        let kept = reports.filter { route in
            !mine(route.names) && !tailnet.contains { rule in
                Sites.under(base(route), rule.names) && !(carved.map {
                    Sites.under($0, rule.names) && Sites.under(base(route), $0)
                } ?? false)
            }
        }
        let rest = carved.flatMap { cut in
            mine(cut) ? nil : reports.filter { Sites.under(cut, base($0)) && (!$0.servers.isEmpty || $0.names.hasPrefix("*.")) }
                .max { base($0).count < base($1).count }
        }.flatMap { route -> TsDns.Route? in
            guard let carved, !kept.contains(route) else { return nil }
            let servers = route.servers.isEmpty ? [TsDns.Server(addr: "", tailnet: true, useWithExitNode: false)] : route.servers
            return .init(names: carved, servers: servers, applies: route.applies)
        }
        var seen = Set<String>()
        return fitting(kept, and: rest, setup.home).compactMap { route in
            let name = base(route)
            let record: EffectiveRule.Record? = route.servers.isEmpty ? (name == route.names ? .exact : .wildcard) : nil
            let rule = EffectiveRule(names: name, action: .refuse, record: record)
            guard seen.insert(rule.matchName).inserted else { return nil }
            if TsDns.isReverse(name) || setup.home.nbRefused { return rule }
            // Both mesh resolvers can answer directly. The match distinguishes NetBird's records.
            if let record { return .init(names: name, action: .tailnetResolver, record: record) }
            for resolver in route.servers {
                let raw = resolver.addr.trimmingCharacters(in: .whitespacesAndNewlines)
                let address = raw.hasSuffix(":53") ? String(raw.dropLast(3)) : raw
                guard let ip = server(address) else { break }
                if resolver.tailnet {
                    return Compiler.isPrivate(ip) ? .init(names: name, action: .manual(.init(names: name, server: ip, via: .netbird))) : rule
                }
                if Compiler.isPrivate(ip) { break }
                if hasDefaultTunnel { return .init(names: name, action: .defaultTunnel(server: ip)) }
            }
            return rule
        }
    }

    /// At most as many names of each sort as the extension takes from one network (`ConfigVet.maxTailnetNames`).
    /// Left out first: names under NetBird's own domains, as those are answered without a rule, then the longest, which
    /// a shorter rule may still cover. [rest], what the tailnet's rules leave to NetBird, always stays.
    private static func fitting(_ kept: [TsDns.Route], and rest: TsDns.Route?, _ home: Home) -> [TsDns.Route] {
        let most = ConfigVet.maxTailnetNames
        let routes = kept + [rest].compactMap { $0 }
        guard routes.count > most else { return routes }
        let domains = netbirdDomains(home)
        func order(_ route: TsDns.Route) -> (Int, Int, String) {
            (route == rest ? -1 : domains.contains { route.names.hasSuffix("." + $0) } ? 1 : 0, route.names.utf8.count, route.names)
        }
        let sorted = routes.sorted { order($0) < order($1) }
        return Array(sorted.filter { !TsDns.isReverse($0.names) }.prefix(most)) + sorted.filter { TsDns.isReverse($0.names) }.prefix(most)
    }

    struct EffectiveRule: Equatable, Sendable {
        enum Record: Equatable, Sendable { case exact, wildcard }

        enum Action: Equatable, Sendable {
            case manual(DnsRule)
            case tailnetResolver
            case tailnet(server: String)
            case defaultTunnel(server: String)
            case refuse
        }

        let names: String
        let action: Action
        /// A suffix and its descendants to leave to the next matching rule, or ordinary DNS.
        let excluding: String?
        /// The reported record's match remains exact or wildcard even if it is refused.
        let record: Record?

        var matchName: String { (record == .exact ? "=" : record == .wildcard ? "." : "") + names }
        var rank: Int { names.utf8.count * 2 + (record == nil ? 0 : 1) }

        init(names: String, action: Action, excluding: String? = nil, record: Record? = nil) {
            self.names = names
            self.action = action
            self.excluding = excluding
            self.record = record
        }
    }

    /// Merges validated saved rules with the current control server's copy, if enabled by the caller.
    /// The first matching entry decides the lookup, including refusals. A manually configured parent
    /// takes precedence over any tailnet child. A manually configured child leaves the parent in place.
    /// The caller supplies the approved MagicDNS suffix and whether the default has a usable tunnel.
    static func effective(manual: [DnsRule], tailnet: TsDns?, acceptedSuffix: String? = nil,
                          hasDefaultTunnel: Bool = false) -> [EffectiveRule] {
        var rules = manual.map { EffectiveRule(names: $0.names, action: .manual($0)) }
        if let tailnet {
            let official = TsDns.sameServer(configured: nil, reported: tailnet.controlURL)
            let carved = tailnet.magicDNSSuffix.flatMap { suffix -> String? in
                if suffix == acceptedSuffix || (official && Compiler.tsSuffixIsTailscales(suffix)) { return nil }
                return suffix
            }
            for route in tailnet.routes {
                let names = route.names
                if TsDns.isReverse(names) {
                    // The report discarded generated reverse routes. Explicit ones must never fall back.
                    rules.append(.init(names: names, action: .refuse))
                    continue
                }
                guard route.applies,
                      !official || !Sites.under(names, "ts.net"),
                      tailnet.magicDNSSuffix.map({ !Sites.under(names, $0) }) ?? true,
                      !manual.contains(where: { Sites.under(names, $0.names) }) else { continue }
                let excluding = carved.flatMap { Sites.under($0, names) ? $0 : nil }
                let action = tailnet.confirmed ? tailnetAction(route, hasDefaultTunnel: hasDefaultTunnel) : .refuse
                rules.append(.init(names: names, action: action, excluding: excluding))
            }
        }
        return rules.sorted { lhs, rhs in
            if lhs.names.count != rhs.names.count { return lhs.names.count > rhs.names.count }
            return lhs.names < rhs.names
        }
    }

    private static func tailnetAction(_ route: TsDns.Route, hasDefaultTunnel: Bool) -> EffectiveRule.Action {
        if route.servers.isEmpty { return .tailnetResolver }
        for resolver in route.servers {
            let address = resolver.addr.hasSuffix(":53") ? String(resolver.addr.dropLast(3)) : resolver.addr
            guard let ip = server(address) else {
                // A missing address or unusable tailnet server ends the search. An unsupported
                // outside server can be skipped while looking for an eligible one in the same list.
                if resolver.addr.isEmpty || resolver.tailnet { return .refuse }
                continue
            }
            if resolver.tailnet { return .tailnet(server: ip) }
            if hasDefaultTunnel, !Compiler.isPrivate(ip) { return .defaultTunnel(server: ip) }
        }
        return .refuse
    }
}
