import Foundation

/// A tailnet DNS report and its confirmation state. The caller supplies the live status and owns the copy's lifetime.
nonisolated struct TsDns: Hashable, Sendable {
    enum Status: Equatable, Sendable {
        case confirmed, unconfirmed, off
    }

    struct Server: Codable, Hashable, Sendable {
        let addr: String
        var tailnet: Bool
        let useWithExitNode: Bool

        private enum CodingKeys: String, CodingKey { case addr, tailnet, useWithExitNode = "withExitNode" }

        // Normalize the default port only for the plain IPv4 resolvers usable by DNS rules.
        fileprivate var identity: String {
            let bare = addr.hasSuffix(":53") ? String(addr.dropLast(3)) : addr
            return DnsRules.server(bare) ?? addr
        }
    }

    struct Route: Hashable, Sendable {
        let names: String
        var servers: [Server]
        let applies: Bool
    }

    let controlURL: String
    let tailnet: String
    let user: String
    let magicDNSSuffix: String?
    private(set) var routes: [Route]
    private(set) var confirmed = true

    /// An empty report is an answer that clears the saved routes.
    var withRoutes: TsDns? { routes.isEmpty ? nil : self }

    private static let maxRoutes = ConfigVet.maxTailnetNames
    private static let maxServers = 4
    private static let maxAddressLength = 255
    private static let officialControl = "https://controlplane.tailscale.com"

    static func status(_ copy: TsDns?) -> Status {
        guard let copy else { return .off }
        return copy.confirmed ? .confirmed : .unconfirmed
    }

    /// The argument is a canonical route name.
    static func isReverse(_ names: String) -> Bool {
        Sites.under(names, "in-addr.arpa") || Sites.under(names, "ip6.arpa")
    }

    /// Nil means the engine gave no usable answer. A valid report with zero routes is an answer.
    static func parse(_ text: String?) -> TsDns? {
        decodeReport(text).flatMap(parse)
    }

    private static func decodeReport(_ text: String?) -> Report? {
        guard let text else { return nil }
        return try? JSONDecoder().decode(Report.self, from: Data(text.utf8))
    }

    private static func parse(_ report: Report) -> TsDns? {
        guard report.available, let routes = report.routes else { return nil }
        let control = trim(report.controlURL)
        guard !control.isEmpty else { return nil }
        let magic = Compiler.tsSuffix(report.magicDNSSuffix)
        // Even a suffix that cannot be approved must stay excluded from broader rules.
        let reportedMagic = magic ?? DnsRules.canonical(report.magicDNSSuffix)
        let trustTSNet = sameServer(configured: nil, reported: control)

        let candidates = routes.compactMap { route -> Route? in
            guard let names = routeNames(route.domain, hasServers: !route.resolvers.isEmpty) else { return nil }

            // Keep unusable entries in place so the route cannot silently fall through to a later resolver.
            let servers = route.resolvers.prefix(maxServers).map { resolver in
                Server(addr: serverAddress(resolver.addr), tailnet: resolver.tailnet,
                       useWithExitNode: resolver.useWithExitNode)
            }
            let applies = routeApplies(names, hasServers: !servers.isEmpty, trustTSNet: trustTSNet, magic: magic)
            return Route(names: names, servers: servers, applies: applies)
        }

        // Pick the same duplicate in any report order. Generated reverse routes were dropped above.
        let sorted = candidates.sorted(by: routePrecedes)
        var previous: String?
        var ordinary: [Route] = []
        var reverse: [Route] = []
        for route in sorted where route.names != previous {
            previous = route.names
            if isReverse(route.names) {
                if reverse.count < maxRoutes { reverse.append(route) }
            } else if ordinary.count < maxRoutes {
                ordinary.append(route)
            }
        }
        return TsDns(controlURL: control, tailnet: report.tailnet, user: report.selfUser,
                     magicDNSSuffix: reportedMagic, routes: ordinary + reverse)
    }

    /// A live sign-in or approval request leaves the previous routes in place, unconfirmed. A report can replace them
    /// only while Running on the configured control server. The caller clears the copy on sign-out, server change or a new key.
    static func publish(_ old: TsDns?, _ parsed: TsDns?, configured: String?, backendState: String,
                        live: Bool, lost: Bool = false) -> TsDns? {
        guard live else { return old }
        if lost || wantsSignIn(backendState) {
            var doubt = old
            doubt?.confirmed = false
            return doubt
        }
        guard backendState == "Running", let parsed, sameServer(configured: configured, reported: parsed.controlURL) else { return old }
        let prior = old.flatMap { sameServer(configured: configured, reported: $0.controlURL) ? $0 : nil }
        return sticky(prior, parsed)
    }

    static func lost(ranOn: Int?, starts: Int, backendState: String) -> Bool {
        ranOn == starts && wantsSignIn(backendState)
    }

    /// Official control aliases match only on the same HTTPS port and path. A nil configuration is Tailscale's default.
    static func sameServer(configured: String?, reported: String) -> Bool {
        guard let configured = controlEndpoint(configured ?? officialControl),
              let reported = controlEndpoint(reported) else { return false }
        let hostMatches = Sites.under(configured.host, "tailscale.com")
            ? Sites.under(reported.host, "tailscale.com")
            : configured.host == reported.host
        return hostMatches && configured.port == reported.port && configured.path == reported.path
    }

    private static func wantsSignIn(_ backendState: String) -> Bool {
        backendState == "NeedsLogin" || backendState == "NeedsMachineAuth"
    }

    private static func sameIdentity(_ a: TsDns, _ b: TsDns) -> Bool {
        !trim(a.tailnet).isEmpty && a.tailnet == b.tailnet && !trim(a.user).isEmpty && a.user == b.user
    }

    /// A withdrawn subnet route must never move its resolver to the default route's provider.
    private static func sticky(_ old: TsDns?, _ parsed: TsDns) -> TsDns {
        guard let old, old.confirmed || sameIdentity(old, parsed) else { return parsed }
        var copy = parsed
        for index in copy.routes.indices {
            let names = copy.routes[index].names
            guard let prior = old.routes.first(where: { $0.names == names }) else { continue }
            let tailnet = prior.servers.filter(\.tailnet).map(\.identity)
            for server in copy.routes[index].servers.indices {
                if tailnet.contains(copy.routes[index].servers[server].identity) {
                    copy.routes[index].servers[server].tailnet = true
                }
            }
        }
        return copy
    }

    private static func routeNames(_ raw: String, hasServers: Bool) -> String? {
        guard let names = trim(raw) == "." ? "." : DnsRules.canonical(raw),
              hasServers || !isReverse(names) else { return nil }
        return names
    }

    private static func routeApplies(_ names: String, hasServers: Bool, trustTSNet: Bool, magic: String?) -> Bool {
        names != "." && (trustTSNet || !Sites.under(names, "ts.net"))
            && (!hasServers || (names != magic && DnsRules.refusal(names) == nil))
    }

    private static func serverAddress(_ raw: String) -> String {
        let address = trim(raw)
        return address.utf16.count <= maxAddressLength ? address : ""
    }

    private static func routePrecedes(_ a: Route, _ b: Route) -> Bool {
        if a.names != b.names { return a.names < b.names }
        if a.servers.count != b.servers.count { return a.servers.count < b.servers.count }
        return a.servers.lexicographicallyPrecedes(b.servers) { lhs, rhs in
            (lhs.addr, lhs.tailnet ? 1 : 0, lhs.useWithExitNode ? 1 : 0) <
                (rhs.addr, rhs.tailnet ? 1 : 0, rhs.useWithExitNode ? 1 : 0)
        }
    }

    private static func controlEndpoint(_ raw: String) -> (host: String, port: Int, path: String)? {
        let text = trim(raw)
        guard let url = URL(string: text, encodingInvalidCharacters: false),
              let parts = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let host = TsLogin.normalized(parts.encodedHost), !host.isEmpty,
              let authority = text.dropFirst("https://".count).split(separator: "/", maxSplits: 1).first,
              !authority.hasSuffix(":"), TsLogin.canSaveControlUrl(text) else { return nil }
        let path = parts.percentEncodedPath.reversed().drop(while: { $0 == "/" }).reversed()
        return (host, parts.port ?? 443, String(path))
    }

    private static func trim(_ text: String) -> String {
        text.trimmingCharacters(in: .whitespacesAndNewlines)
    }
}

nonisolated extension TsDns {
    /// Connection-side publication, dormant until a confirmed tunnel can supply the report.
    struct Publication {
        struct Run: Equatable {
            var start: Int
            var watch: Int
            var credentials: Int
            /// The control server of the confirmed engine, using the default URL when none was configured.
            var controlURL: String

            /// An early watch can acquire a witness when its engine is confirmed. A watch that already had one
            /// must keep it so the caller can reject an observation from a superseded run.
            static func forWatch(_ watch: Int, openedWith initial: Self?, current: () -> Self?) -> Self? {
                guard let run = initial ?? current(), run.watch == watch else { return nil }
                return run
            }
        }

        private(set) var ranOn: Run?

        /// A replacement for Home.tsDns, or nil to leave it alone. The connection supplies a witness only for its
        /// live, confirmed Tailscale engine. Read and apply on the same actor so a newer identity edit wins.
        mutating func receive(_ state: String, from run: Run, current: () -> (run: Run, home: Home)?,
                              read: () -> String?) -> TsDns? {
            func currentHome() -> Home? {
                guard let (observed, home) = current(), observed == run,
                      TsDns.sameServer(configured: home.tsControlUrl, reported: run.controlURL) else { return nil }
                return home
            }
            guard let before = currentHome() else { return nil }
            let running = state == "Running"
            let parsed = running ? TsDns.parse(read()) : nil
            // A stop or credential change can overtake a read. Use the latest copy from the same observation.
            guard let home = running ? currentHome() : before else { return nil }
            if let parsed, !TsDns.sameServer(configured: run.controlURL, reported: parsed.controlURL) { return nil }
            let lost = TsDns.lost(ranOn: ranOn == run ? run.start : nil, starts: run.start, backendState: state)
            if running { ranOn = run }
            let copy = TsDns.publish(home.tsDns, parsed, configured: home.tsControlUrl, backendState: state,
                                     live: true, lost: lost)
            return copy == home.tsDns ? nil : copy
        }
    }
}

nonisolated extension TsDns.Publication.Run {
    init?(start: Int, watch: Int, credentials: Int, running: Home, saved: Home) {
        guard TsLogin.sameServer(running.tsControlUrl, saved.tsControlUrl),
              running.tsEnrolled == saved.tsEnrolled else { return nil }
        // The running setup can still carry the retired key in memory. An enrolled engine never uses it.
        let retiredKey = running.tsEnrolled != nil && saved.tsAuthKey == nil
        guard retiredKey || running.tsAuthKey.map({ Data($0.utf8) }) == saved.tsAuthKey.map({ Data($0.utf8) }) else { return nil }
        self.init(start: start, watch: watch, credentials: credentials,
                  controlURL: running.tsControlUrl ?? TsEnrolment.tailscaleControl)
    }
}

// The offline settings representation preserves the snapshot as stored, including refusals and resolver order.
nonisolated extension TsDns: Codable {
    private enum CodingKeys: String, CodingKey {
        case controlURL = "controlUrl", tailnet, user, magicDNSSuffix, routes, confirmed
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        controlURL = try c.decode(String.self, forKey: .controlURL)
        tailnet = try c.decode(String.self, forKey: .tailnet)
        user = try c.decode(String.self, forKey: .user)
        magicDNSSuffix = try c.decodeIfPresent(String.self, forKey: .magicDNSSuffix)
        let decodedRoutes = try c.decode([Route].self, forKey: .routes)
        let trustTSNet = Self.sameServer(configured: nil, reported: controlURL)
        let magic = Compiler.tsSuffix(magicDNSSuffix)
        for route in decodedRoutes {
            let hasServers = !route.servers.isEmpty
            guard Self.routeNames(route.names, hasServers: hasServers) == route.names,
                  route.servers.count <= Self.maxServers,
                  route.servers.allSatisfy({ Self.serverAddress($0.addr) == $0.addr }),
                  !route.applies || Self.routeApplies(route.names, hasServers: hasServers, trustTSNet: trustTSNet,
                                                      magic: magic) else {
                throw DecodingError.dataCorruptedError(forKey: .routes, in: c,
                                                       debugDescription: "Invalid offline tailnet DNS route")
            }
        }
        routes = decodedRoutes
        confirmed = try c.decodeIfPresentKey(.confirmed, default: true)
    }
}

nonisolated extension TsDns.Route: Codable {
    private enum CodingKeys: String, CodingKey { case names, servers, applies }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        names = try c.decode(String.self, forKey: .names)
        servers = try c.decode([TsDns.Server].self, forKey: .servers)
        applies = try c.decodeIfPresentKey(.applies, default: true)
    }
}

private nonisolated extension TsDns {
    // The C-6 report also includes search domains and resolver bootstrap addresses. Neither is used by this copy.
    struct Report: Decodable {
        let available: Bool
        let controlURL: String
        let tailnet: String
        let selfUser: String
        let magicDNSSuffix: String
        let routes: [ReportedRoute]?

        enum CodingKeys: String, CodingKey { case available, controlURL, tailnet, selfUser, magicDNSSuffix, routes }

        init(from decoder: Decoder) throws {
            let fields = try decoder.container(keyedBy: CodingKeys.self)
            available = try fields.decode(Bool.self, forKey: .available)
            controlURL = try fields.decodeIfPresentKey(.controlURL, default: "")
            tailnet = try fields.decodeIfPresentKey(.tailnet, default: "")
            selfUser = try fields.decodeIfPresentKey(.selfUser, default: "")
            magicDNSSuffix = try fields.decodeIfPresentKey(.magicDNSSuffix, default: "")
            routes = try fields.decodeIfPresent([ReportedRoute].self, forKey: .routes)
        }
    }

    struct ReportedRoute: Decodable {
        let domain: String
        let resolvers: [ReportedServer]

        enum CodingKeys: String, CodingKey { case domain, resolvers }

        init(from decoder: Decoder) throws {
            let fields = try decoder.container(keyedBy: CodingKeys.self)
            domain = try fields.decode(String.self, forKey: .domain)
            resolvers = try fields.decodeIfPresentKey(.resolvers, default: [])
        }
    }

    struct ReportedServer: Decodable {
        let addr: String
        let tailnet: Bool
        let useWithExitNode: Bool

        enum CodingKeys: String, CodingKey { case addr, tailnet, useWithExitNode }

        init(from decoder: Decoder) throws {
            let fields = try decoder.container(keyedBy: CodingKeys.self)
            addr = try fields.decodeIfPresentKey(.addr, default: "")
            tailnet = try fields.decodeIfPresentKey(.tailnet, default: false)
            useWithExitNode = try fields.decodeIfPresentKey(.useWithExitNode, default: false)
        }
    }
}

private nonisolated extension KeyedDecodingContainer {
    // Defaults in the Android report apply to missing keys. Null for a non-optional value is malformed.
    func decodeIfPresentKey<T: Decodable>(_ key: Key, default value: T) throws -> T {
        try contains(key) ? decode(T.self, forKey: key) : value
    }
}
