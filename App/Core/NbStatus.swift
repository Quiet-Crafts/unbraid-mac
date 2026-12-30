import Foundation

/// The built-in NetBird client as the engine reports it.
nonisolated struct NbStatus: Decodable, Equatable, Sendable {
    var state = "off"
    var error: String?
    var needsLogin = false
    var ip: String?
    var ipv6: String?
    var fqdn: String?
    var network: String?
    var management = false
    var peers: [Peer] = []
    var exitNodes: [ExitNode] = []
    var routes: [String] = []
    var dns: [Dns] = []
    var accepted: Bool?

    struct Peer: Decodable, Equatable, Sendable {
        var fqdn: String
        var ip: String
        var connected: Bool
        var relayed: Bool
        var key: String
        var ipv6: String
        var handshake: Int64
        var exit: Bool

        private enum CodingKeys: String, CodingKey { case fqdn, ip, connected, relayed, key, ipv6, handshake, exit }
        init(from d: Decoder) throws {
            let c = try d.container(keyedBy: CodingKeys.self)
            fqdn = try c.decodeIfPresent(String.self, forKey: .fqdn) ?? ""
            ip = try c.decodeIfPresent(String.self, forKey: .ip) ?? ""
            connected = try c.decodeIfPresent(Bool.self, forKey: .connected) ?? false
            relayed = try c.decodeIfPresent(Bool.self, forKey: .relayed) ?? false
            key = try c.decodeIfPresent(String.self, forKey: .key) ?? ""
            ipv6 = try c.decodeIfPresent(String.self, forKey: .ipv6) ?? ""
            handshake = try c.decodeIfPresent(Int64.self, forKey: .handshake) ?? 0
            exit = try c.decodeIfPresent(Bool.self, forKey: .exit) ?? false
        }
    }

    struct ExitNode: Decodable, Equatable, Sendable {
        let id: String
        let name: String
        let selected: Bool
        let online: Bool

        var label: String { name.split(separator: ".", omittingEmptySubsequences: false).first.flatMap { $0.isEmpty ? nil : String($0) } ?? id }

        init(savedID id: String, label: String) {
            self.id = id
            name = label == id ? "" : label
            selected = false
            online = false
        }

        private enum CodingKeys: String, CodingKey { case id, name, selected, online }
        init(from d: Decoder) throws {
            let c = try d.container(keyedBy: CodingKeys.self)
            id = try c.decode(String.self, forKey: .id)
            name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
            selected = try c.decodeIfPresent(Bool.self, forKey: .selected) ?? false
            online = try c.decodeIfPresent(Bool.self, forKey: .online) ?? false
        }
    }

    struct Dns: Equatable, Sendable {
        let names: String
        var servers: [String] = []
    }

    struct Device: Equatable, Sendable {
        var id: String
        var name: String
        var dns: String?
        var ip: String?
        var ipv6: String?
        var online: Bool
        var exitOption: Bool
        var lastSeen: Int64
        var status: String

        func line(at now: Date) -> String {
            let seen = status == NbStatus.notConnected ? TailnetDevices.seen(lastSeen, now: now)?.lowercased() : nil
            return [status, seen, exitOption ? "Exit node" : nil].compactMap { $0 }.joined(separator: " · ")
        }
    }

    struct Directory: Equatable, Sendable {
        let device: Device
        let peers: [Device]
        let domain: String?
    }

    static let notConnected = "Not connected"
    var running: Bool { state == "running" }
    var registered: Bool { accepted ?? running }
    var retrying: Bool { state == "starting" && error?.isEmpty == false }
    var untrusted: Bool { retrying && error?.contains("certificate not trusted") == true }
    var networks: Compiler.NbNets { .init(own: network, routed: routes.sorted()) }
    var offered: Set<String> { Set(exitNodes.lazy.map(\.id).filter { !$0.isEmpty }) }
    var domain: String? {
        let name = fqdn?.trimmingCharacters(in: CharacterSet(charactersIn: ".")) ?? ""
        guard let dot = name.firstIndex(of: ".") else { return nil }
        let domain = name.suffix(from: name.index(after: dot))
        return domain.contains(".") ? String(domain) : nil
    }

    func homeLine(signIn: Bool) -> String {
        if signIn { return "NetBird · Sign-in needed" }
        if state == "failed" || retrying { return "NetBird · Couldn't connect" }
        if running { return "NetBird · \(peers.count == 1 ? "1 device" : "\(peers.count) devices")" }
        return state == "starting" ? "NetBird · Connecting" : "NetBird"
    }

    var dnsRoutes: [TsDns.Route] {
        let inside = networks.all.filter(Compiler.isPrivate)
        var resolvers: [String: TsDns.Server] = [:]
        var seen = Set<String>()
        return dns.compactMap { d -> TsDns.Route? in
            let wildcard = d.servers.isEmpty && d.names.hasPrefix("*.")
            let raw = wildcard ? String(d.names.dropFirst(2)) : d.names
            guard let base = DnsRules.canonical(raw), !d.servers.isEmpty || !TsDns.isReverse(base) else { return nil }
            let names = wildcard ? "*." + base : base
            guard seen.insert(names + (d.servers.isEmpty ? "" : "|")).inserted else { return nil }
            let servers = d.servers.map { address -> TsDns.Server in
                if let resolved = resolvers[address] { return resolved }
                let host = address.split(separator: ":", omittingEmptySubsequences: false).first.map(String.init) ?? ""
                let inNetwork = inside.contains { range in
                    guard let length = range.split(separator: "/").last, let canonical = Compiler.canonical(range) else { return false }
                    return Compiler.canonical("\(host)/\(length)") == canonical
                }
                let resolved = TsDns.Server(addr: address, tailnet: inNetwork, useWithExitNode: false)
                resolvers[address] = resolved
                return resolved
            }
            let applies = DnsRules.refusal(base) == nil && !Sites.shares(base)
            return .init(names: names, servers: servers, applies: applies)
        }.sorted { ($0.names, $0.servers.count) < ($1.names, $1.servers.count) }
    }

    func directory() -> Directory? {
        guard running else { return nil }
        func present(_ name: String?) -> String? {
            let trimmed = name?.trimmingCharacters(in: CharacterSet(charactersIn: ".").union(.whitespacesAndNewlines))
            return trimmed?.isEmpty == false ? trimmed : nil
        }
        func label(_ dns: String?, _ ip: String?) -> String {
            if let head = dns?.split(separator: ".").first { return Backup.label(String(head), or: ip ?? "") }
            return ip ?? ""
        }
        let own = present(fqdn)
        let device = Device(id: "self", name: label(own, ip), dns: own, ip: ip, ipv6: present(ipv6), online: true,
                            exitOption: false, lastSeen: 0, status: management ? "Connected" : "Connected · management server unreachable")
        var seen = Set<String>()
        let others = peers.compactMap { p -> Device? in
            guard !p.ip.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, seen.insert(p.ip).inserted else { return nil }
            let dns = present(p.fqdn)
            return Device(id: p.key.isEmpty ? p.ip : p.key, name: label(dns, p.ip), dns: dns, ip: p.ip, ipv6: present(p.ipv6),
                          online: p.connected, exitOption: p.exit, lastSeen: p.handshake,
                          status: p.connected ? (p.relayed ? "Connected · relayed" : "Connected · direct") : Self.notConnected)
        }.sorted { a, b in a.online == b.online ? a.name.lowercased() < b.name.lowercased() : a.online }
        return Directory(device: device, peers: others, domain: domain)
    }

    /// Unavailable or unreadable is unknown. An explicit engine `off` is a known state.
    static func parse(_ raw: Data?) -> NbStatus? {
        guard let raw, let status = try? JSONDecoder().decode(Self.self, from: raw),
              ["off", "starting", "running", "failed"].contains(status.state) else { return nil }
        return status
    }

    struct SavedMap: Codable, Equatable, Sendable {
        private struct Exit: Codable, Equatable, Sendable {
            let id: String
            let label: String
        }

        let account: String
        let rules: Rules
        private let exits: [Exit]?

        init(account: String, rules: Rules, exitNodes: [ExitNode] = []) {
            self.account = account
            self.rules = rules
            exits = exitNodes.map { Exit(id: $0.id, label: $0.label) }
        }

        var exitNodes: [ExitNode] { (exits ?? []).map { ExitNode(savedID: $0.id, label: $0.label) } }

        static func open(_ data: Data, account: String) -> Self? {
            guard let map = try? JSONDecoder().decode(Self.self, from: data), map.account == account else { return nil }
            return map
        }
    }

    struct Rules: Codable, Equatable, Sendable {
        var nets = Compiler.NbNets()
        var offered: Set<String>?
        var hasReport: Bool { offered != nil }

        static func report(_ status: NbStatus?, for setup: Setup) -> Self {
            guard setup.netbird, let status, status.running else { return Self() }
            return Self(nets: status.networks, offered: status.offered)
        }

        func used(in setup: Setup) -> Self {
            guard setup.netbird else { return Self() }
            return Self(nets: Compiler.nbHome(setup, nets), offered: offered)
        }

        func forAccount(_ account: String?, running: Setup, saved: Setup) -> Self {
            guard running.netbird, let account, account == running.home.nbAccount, account == saved.home.nbAccount else { return Self() }
            return self
        }

        init(nets: Compiler.NbNets = .init(), offered: Set<String>? = nil) {
            self.nets = nets; self.offered = offered
        }

        init(_ input: Compiler.Input) { self.init(nets: input.nbNets, offered: input.offeredNetbirdExits) }

        func write(to input: inout Compiler.Input) {
            input.nbNets = nets
            input.offeredNetbirdExits = offered
        }
    }

    struct Change: Sendable {
        let ask: Ask
        let before: Home
        let after: Home
        let reload: Bool

        /// Observations that need no restart, including consumption of a setup key.
        func remember(in input: inout Compiler.Input) {
            guard input.setup.home.nbAccount == ask.account else { return }
            if input.setup.home.nbSetupKey == ask.key, before.nbSetupKey != after.nbSetupKey {
                input.setup.home.nbSetupKey = after.nbSetupKey
                input.setup.home.nbNew = after.nbNew
            }
            if input.setup.home.nbHost == before.nbHost { input.setup.home.nbHost = after.nbHost }
            if input.setup.home.nbFilter == before.nbFilter { input.setup.home.nbFilter = after.nbFilter }
            if before.nbDns != after.nbDns || before.nbRefused != after.nbRefused {
                var candidate = input
                candidate.setup.home.nbDns = after.nbDns
                candidate.setup.home.nbRefused = after.nbRefused
                if let running = try? Compiler.compile(input), (try? Compiler.compile(candidate)) == running { input = candidate }
            }
        }
    }

    struct Ask: Equatable, Sendable {
        let engine: String
        let generation: Int
        let account: String
        let key: String?
    }

    static func ask(on: Bool, paused: Bool, owner: Bool, engine: String?, generation: Int, running: Setup?, saved: Setup) -> Ask? {
        guard on, !paused, owner, let engine, let running, running.netbird, saved.netbird,
              let account = running.home.nbAccount, account == saved.home.nbAccount,
              running.home.nbSetupKey == saved.home.nbSetupKey else { return nil }
        return Ask(engine: engine, generation: generation, account: account, key: running.home.nbSetupKey)
    }

    func afterRegistration(_ home: Home, asked: Ask) -> Home {
        guard registered, let key = asked.key, home.nbAccount == asked.account, home.nbSetupKey == key else { return home }
        var next = home
        next.nbSetupKey = nil
        next.nbNew = false
        return next
    }

    func savedHome(_ home: Home, asked: Ask, filter: String?, namesDue: Bool) -> Home {
        guard home.nbAccount == asked.account, home.nbSetupKey == asked.key else { return home }
        var next = afterRegistration(home, asked: asked)
        if needsLogin { next.nbRefused = true }
        if running {
            if let filter { next.nbFilter = filter }
            if next.nbHost == nil, let fqdn, let label = fqdn.split(separator: ".").first {
                next.nbHost = TsLogin.deviceName(String(label))
            }
            if home.nbRefused || namesDue { next.nbDns = dnsRoutes }
            next.nbRefused = needsLogin
        }
        return next
    }
}

nonisolated extension NbStatus.Dns: Decodable {
    private enum CodingKeys: String, CodingKey { case names, servers }
    init(from d: Decoder) throws {
        let c = try d.container(keyedBy: CodingKeys.self)
        names = try c.decode(String.self, forKey: .names)
        servers = try c.decodeIfPresent([String].self, forKey: .servers) ?? []
    }
}

nonisolated extension NbStatus {
    private enum CodingKeys: String, CodingKey {
        case state, error, needsLogin = "needs_login", ip, ipv6, fqdn, network, management, peers
        case exitNodes = "exit_nodes", routes, dns, registered
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        state = try c.decode(String.self, forKey: .state)
        error = try c.decodeIfPresent(String.self, forKey: .error)
        needsLogin = try c.decodeIfPresent(Bool.self, forKey: .needsLogin) ?? false
        ip = try c.decodeIfPresent(String.self, forKey: .ip)
        ipv6 = try c.decodeIfPresent(String.self, forKey: .ipv6)
        fqdn = try c.decodeIfPresent(String.self, forKey: .fqdn)
        network = try c.decodeIfPresent(String.self, forKey: .network)
        management = try c.decodeIfPresent(Bool.self, forKey: .management) ?? false
        peers = try c.decodeIfPresent([Peer].self, forKey: .peers) ?? []
        exitNodes = try c.decodeIfPresent([ExitNode].self, forKey: .exitNodes) ?? []
        routes = try c.decodeIfPresent([String].self, forKey: .routes) ?? []
        dns = try c.decodeIfPresent([Dns].self, forKey: .dns) ?? []
        accepted = try c.decodeIfPresent(Bool.self, forKey: .registered)
    }
}

/// Space out restarts as peers come and go. Milliseconds on a monotonic clock, as on Android.
nonisolated struct NbReloads {
    private var at: Int64 = 0
    private var wait: Int64 = 0
    private var additions: [Int64] = []
    private var additionWait: Int64 = 0

    mutating func due(_ running: Compiler.NbNets, _ reported: Compiler.NbNets, now: Int64, dns: Bool = false) -> Bool {
        let elapsed = now - at
        if elapsed >= 600_000 { wait = 0; additionWait = 0 }
        func used(_ nets: Compiler.NbNets) -> Set<String> { Set(nets.all.compactMap(Compiler.canonical).filter(Compiler.isPrivate)) }
        if !dns && used(running).isSuperset(of: used(reported)) {
            guard elapsed >= wait else { return false }
            wait = min(300_000, max(10_000, wait * 2))
        } else if additionWait > 0 || additions.filter({ now - $0 < 60_000 }).count >= 3 {
            let next = max(additionWait, 10_000)
            guard elapsed >= next else { return false }
            additionWait = min(60_000, next * 2)
        } else {
            additions = Array((additions + [now]).suffix(3))
        }
        at = now
        return true
    }
}
