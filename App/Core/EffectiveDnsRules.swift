nonisolated extension DnsRules {
    struct EffectiveRule: Equatable, Sendable {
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

        init(names: String, action: Action, excluding: String? = nil) {
            self.names = names
            self.action = action
            self.excluding = excluding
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
