import CoreFoundation
import CryptoKit
import Foundation

/// What a restore does to the traffic, asked of the compiler rather than worked out beside it: this Mac's setup and the
/// restored one are compiled the way the engine gets them (with stand-in tunnels for provider routes, which a sheet has
/// no sign-in for, and the same app patterns), and the same connections are walked through both configs' route rules as
/// the engine walks them: first match, `resolve` and `sniff` going on to the next rule. What each connection then gets
/// (refused, a tunnel, Direct; and whose resolver looks its names up) is compared.
nonisolated enum RestoreTraffic {
    /// How one connection leaves under a compiled config.
    struct Outcome: Equatable, Sendable {
        enum Exit: Equatable, Sendable { case rejected, direct, home, tunnel(String) }
        /// Who answers the lookups of its name: unbraid's DNS filter, the provider's own blocking, the local network's
        /// resolver, or the route's own. Nil for a connection to an address.
        enum Resolver: Equatable, Sendable { case filter, provider, local, route }
        var exit: Exit
        var resolver: Resolver?
        /// How the DNS filter that answers is asked: through a tunnel, or directly. Nil for any other resolver, and where
        /// it can't be told.
        enum Way: Equatable, Sendable { case tunnel, direct }
        var filterWay: Way?
    }

    /// A compiled config, read for walking.
    final class Config {
        let rules: [[String: Any]]
        /// The lookup rules, and the resolver of what none claims.
        var dns: [[String: Any]] = [], dnsFinal = "local"
        /// The filter may be inside a NetBird network this Mac hasn't been told about: asked directly here, perhaps not then.
        var filterMayBeInside = false
        let final: String
        let servers: [String: [String: Any]]
        let defaultResolver: String
        /// The addresses of providers' own blocking resolvers, to tell them from a route's ordinary one.
        let blocking: Set<String>
        /// One matcher per list of program patterns a rule holds, made once for every walk of this config. The patterns
        /// the compiler writes for apps are literal paths (`Compiler.pattern(forPath:)`): those are compared as text;
        /// anything else is one expression for the whole list.
        private var matchers: [[String]: Matcher] = [:]
        private struct Matcher {
            /// Bundles (a path inside), tools (that path), each lower-cased when the pattern ignores case.
            var bundles: [(String, Bool)] = [], tools: [(String, Bool)] = []
            var rest: NSRegularExpression?
            func matches(_ path: String) -> Bool {
                let lower = path.lowercased()
                if bundles.contains(where: { ($0.1 ? lower : path).hasPrefix($0.0) }) { return true }
                if tools.contains(where: { ($0.1 ? lower : path) == $0.0 }) { return true }
                return rest?.firstMatch(in: path, range: NSRange(path.startIndex..., in: path)) != nil
            }
        }

        /// A website rule's names (`domain`, and as `domain_suffix` the same ones with a dot before them) under one key, as
        /// a set: a profile holds thousands, and every walk asks every rule.
        static let websites = "websites"
        static func folded(_ rule: [String: Any]) -> [String: Any] {
            var r = rule
            if let names = r["domain"] as? [String], r["domain_suffix"] as? [String] == names.map({ "." + $0 }), names.allSatisfy(Sites.isClean) {
                r["domain"] = nil
                r["domain_suffix"] = nil
                r[websites] = Set(names)
            }
            if let own = r["rules"] as? [[String: Any]] { r["rules"] = own.map(folded) }
            return r
        }

        /// The names other rules than the websites' match by: the own network's, the tailnet's, a provider's sign-in.
        lazy var otherNames: Set<String> = {
            func names(_ r: [String: Any]) -> [String] {
                (strings(r["domain"]) + strings(r["domain_suffix"])).map { $0.hasPrefix(".") ? String($0.dropFirst()) : $0 }
                    + ((r["rules"] as? [[String: Any]]) ?? []).flatMap(names)
            }
            return Set((rules + dns).flatMap(names))
        }()

        init(rules given: [[String: Any]], final: String, servers: [String: [String: Any]], defaultResolver: String, blocking: Set<String>) {
            let rules = given.map(Self.folded)
            (self.rules, self.final, self.servers, self.defaultResolver, self.blocking) = (rules, final, servers, defaultResolver, blocking)
        }

        func matches(_ patterns: [String], _ path: String) -> Bool {
            if let m = matchers[patterns] { return m.matches(path) }
            var m = Matcher(), other: [String] = []
            for p in patterns {
                let fold = p.hasPrefix("(?i)")
                // Literal only when it reads back to exactly the pattern the compiler would write for it.
                if let sample = samplePath(p) {
                    let bundle = p.hasSuffix("/"), path = bundle ? String(sample.dropLast("/Contents/MacOS/main".count)) : sample
                    if Compiler.pattern(forPath: path, ignoringCase: fold) == p {
                        if bundle { m.bundles.append(((fold ? path.lowercased() : path) + "/", fold)) } else { m.tools.append((fold ? path.lowercased() : path, fold)) }
                        continue
                    }
                }
                other.append(p)
            }
            if !other.isEmpty { m.rest = try? NSRegularExpression(pattern: other.map { "(?:\($0))" }.joined(separator: "|")) }
            matchers[patterns] = m
            return m.matches(path)
        }
    }

    /// unbraid's own bundle as the compiler is given it (its traffic always goes direct).
    static let selfPattern = Compiler.pattern(forPath: "/Applications/unbraid.app", ignoringCase: true)
    /// A program no app rule names: it follows the default route.
    static let otherProgram = "/Applications/Another Program (unbraid check).app/Contents/MacOS/another"
    /// A name no website rule covers, and the address its lookup gets on a VPN: an ordinary site on the internet.
    static let otherName = "unbraid-check.example", publicAddress = "203.0.113.80"

    /// A program like `otherProgram` that none of `patterns` (the apps compiled on both sides) matches: one that takes
    /// the default route on both sides, whatever apps are installed where.
    static func outsideProgram(_ patterns: [String], in config: Config) -> String {
        let candidates = [otherProgram] + (1...200).map { "/Applications/Another Program (unbraid check \($0)).app/Contents/MacOS/another" }
        return candidates.first { !config.matches(patterns, $0) } ?? otherProgram
    }
    /// A name like `otherName` that no website saved in `setups` covers, nor a name on the own network or in a Tailscale
    /// network: one that takes the default route (or its app's) on both sides, whatever websites are saved.
    static func outsideName(_ setups: [Setup]) -> String {
        func free(_ n: String) -> Bool {
            !setups.contains { s in SiteMatch.nearest(n) { s.sites[$0] != nil } != nil } && setups.allSatisfy { Sites.ownNetwork(n, tailnet: Sites.tailnet(of: $0)) == nil }
        }
        // No website covers two of these, so one more than there are always holds a free one.
        return (0...setups.reduce(1) { $0 + $1.sites.count }).lazy.map { $0 == 0 ? otherName : "unbraid-check-\($0).example" }.first(where: free) ?? otherName
    }
    /// The address the fake resolver hands out for a name (the first stand-in range).
    static let fakeAddress = "198.18.0.5"

    /// The patterns the compiler would get for `keys`, made up from their keys as a backup's check does: an app's key
    /// names its bundle in /Applications, a tool's is its path.
    static func patterns(_ keys: some Sequence<String>) -> [String: [String]] {
        Dictionary(uniqueKeysWithValues: Set(keys).map { key in (key, [Compiler.pattern(forPath: key.hasPrefix("/") ? key : "/Applications/\(key).app", ignoringCase: true)]) })
    }

    /// `s` compiled with stand-in tunnels: a provider route gets a WireGuard tunnel of its own (provider routes can't be
    /// connected without a sign-in, which a restore doesn't touch), an own server's route its config, a route waiting for
    /// its config none (refused, as it is). Nil when the compiler refuses the setup.
    /// [nbNets]: the networks NetBird reported (`Store.netbirdRules`); without them a server inside one counts as outside.
    static func compile(_ s: Setup, apps: [String: [String]], nbNets: Compiler.NbNets = .init(),
                        tailnetDNSEnabled: Bool = ConfigVet.tailnetDNSEnabled) -> Config? {
        let waitsForNets = s.home.netbird && s.home.netbirdReady && nbNets.all.isEmpty
        // As on any network that isn't trusted: a restore never brings a trusted one.
        var s = s
        s.home.pauseOnWifi = nil
        // A NetBird sign-in page open now is over in minutes.
        s.home.nbSignInHost = nil; s.home.nbSignInApp = nil
        // A NetBird exit that can't sign in yet is still a VPN route here, as a Tailscale exit is: a made-up sign-in stands
        // in, only for this check, or an app on it would count as blocked now.
        if !s.home.netbirdReady, s.nbExit != nil {
            s.home.netbird = false
            s.home.nbManagementUrl = "https://netbird.invalid"
            s.home.nbPrivateKey = Data(repeating: 1, count: 32).base64EncodedString()
        }
        var links: [String: Link] = [:], blocked: Set<String> = []
        for (n, r) in s.routes.enumerated() {
            if LinkPicker.keyLeftOut(r, in: s) { blocked.insert(r.id) }
            else if let l = LinkPicker.imported(r) { links[r.id] = l }
            else { links[r.id] = standIn(r, n, s) }
        }
        // Routes on a Via (a provider's included) behave as they will: through an entry that has a tunnel, else refused.
        for r in s.activeRoutes where r.via != nil {
            if s.viaProblem(r) != nil || (!r.viaNative && r.via.map { links[$0] == nil } == true) { links[r.id] = nil; blocked.insert(r.id) }
            else if r.viaNative, case .wg(let sv, var p, let ports, let entries)? = links[r.id] { p.hopEntry = "192.0.2.1"; links[r.id] = .wg(sv, p, ports: ports, entries: entries) }
        }
        var input = Compiler.Input(setup: s, links: links, blocked: blocked, apps: apps, selfPattern: selfPattern,
                                   tsSuffix: s.tailscale ? Compiler.trustedStoredSuffix(s.home) : nil, ownerless: .refusedWhileSplit,
                                   tailnetDNSEnabled: tailnetDNSEnabled)
        if s.netbird { input.nbNets = nbNets }
        // A proxy route with a login that doesn't wait for its password runs, as it will: a made-up password stands in
        // for each, only for this check. It is never stored, shown or sent anywhere.
        input.socks5 = Dictionary(s.routes.compactMap { r in r.socks5.flatMap { !r.keyless && $0.username != nil ? ($0.item, "x") : nil } }) { a, _ in a }
        guard let text = try? Compiler.compile(input), let o = try? JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any],
              let route = o["route"] as? [String: Any], let rules = route["rules"] as? [[String: Any]], let final = route["final"] as? String,
              let dns = o["dns"] as? [String: Any] else { return nil }
        let servers = Dictionary(((dns["servers"] as? [[String: Any]]) ?? []).compactMap { d in (d["tag"] as? String).map { ($0, d) } }) { a, _ in a }
        let blocking = Set(["nord", "mullvad", "pia", "ivpn"].compactMap { p in Providers.get(p)?.blockingDns { s.opt(p, $0) } })
        let c = Config(rules: rules, final: final, servers: servers,
                       defaultResolver: (route["default_domain_resolver"] as? String) ?? (dns["final"] as? String) ?? "local", blocking: blocking)
        c.dns = ((dns["rules"] as? [[String: Any]]) ?? []).map(Config.folded)
        c.dnsFinal = dns["final"] as? String ?? "local"
        if let filter = s.prefs.effectiveFilter.server, !filter.byName, waitsForNets {
            c.filterMayBeInside = Compiler.isPrivate(filter.address) || Compiler.within(filter.address, Compiler.tailnet)
        }
        return c
    }

    /// A WireGuard tunnel of its own for provider route `r`, made up: distinct per route, so no two share one.
    /// With the provider's Disguise on, the tunnel carries the hop the compiler requires, made up the same way: a public
    /// placeholder address that passes the compiler's checks and is never contacted.
    private static func standIn(_ r: Route, _ n: Int, _ s: Setup) -> Link {
        func key(_ salt: String) -> String { Data(SHA256.hash(data: Data((salt + r.id).utf8))).base64EncodedString() }
        let host = "198.51.100.\(n % 250 + 1)"
        var peer = WgPeer(name: r.name, privateKey: key("private"), address: ["10.5.0.2/32"], publicKey: key("public"), endpoint: "\(host):51820",
                          allowedIps: ["0.0.0.0/0"])
        switch r.imported ? nil : s.disguiseMode(r.loc.provider) {
        case .shadowsocks?: peer.ss = SsHop(server: "1.2.3.4", port: 8388, method: "aes-256-gcm", password: "unbraid-check")
        case .v2ray?:
            // The compiler takes the hop from what the server offers (`disguise`), as it does for a picked tunnel.
            let hop = Vmess(server: "1.2.3.4", port: 80, uuid: "00000000-0000-4000-8000-000000000000")
            peer.vmess = hop
            peer.disguise = Disguise(vmess: hop, wgPort: 15351)
        case nil: break
        }
        return .wg(Server(name: r.name, host: host, ip: host, publicKey: peer.publicKey, load: 0), peer)
    }

    private enum ManualCheck {
        case legacy
        case scope([String: Any])
        case unknown
    }

    private static func manualTrue(_ value: Any?) -> Bool {
        guard let flag = value as? NSNumber, CFGetTypeID(flag) == CFBooleanGetTypeID() else { return false }
        return flag.boolValue
    }

    private static func manualServer(_ value: Any?, in c: Config) -> Bool {
        guard let tag = value as? String, let server = c.servers[tag] else { return false }
        if tag == "dns-tailnet" {
            return server["type"] as? String == "tailscale" && server["endpoint"] as? String == Compiler.tsTag
        }
        if tag == "dns-netbird" {
            return server["type"] as? String == "netbird" && server["endpoint"] as? String == Compiler.nbTag
        }
        guard server["type"] as? String == "udp", let detour = server["detour"] as? String,
              let address = server["server"] as? String, DnsRules.server(address) == address else { return false }
        return ["home-wg", Compiler.tsTag, Compiler.nbTag].contains(detour)
            || tag.hasPrefix("dns-rule-") && detour == c.final && detour.hasPrefix("r-") && ConfigVet.previewOutsideResolver(address)
    }

    private static func carvedScope(_ decision: ManualCheck, excluding: String?) -> ManualCheck {
        guard case .scope(let predicate) = decision, let excluding else { return decision }
        return .scope(["type": "logical", "mode": "and", "rules": [
            predicate, ["domain_suffix": [excluding], "invert": true],
        ]])
    }

    /// The compiler puts one canonical suffix in each manual decision. Read only the name-side predicate.
    private static func manualNameScope(_ rule: [String: Any], keys: Set<String>, addressQuery: Bool = false) -> ManualCheck {
        let expected = addressQuery ? keys.union(["query_type", "domain_suffix"]) : keys.union(["domain_suffix"])
        guard Set(rule.keys) == expected, let names = rule["domain_suffix"] as? [String],
              names.count == 1, let name = names.first, DnsRules.canonical(name) == name
        else { return .unknown }
        var predicate: [String: Any] = ["domain_suffix": names]
        if addressQuery {
            guard let types = rule["query_type"] as? [String], types.count == 2, Set(types) == ["A", "AAAA"]
            else { return .unknown }
            predicate["query_type"] = types
        }
        return .scope(predicate)
    }

    private static func manualDNS(_ original: [String: Any], in c: Config) -> ManualCheck {
        let (rule, excluding) = ConfigVet.previewCarve(original)
        func scope(_ predicate: [String: Any], keys: Set<String>, addressQuery: Bool = false) -> ManualCheck {
            carvedScope(manualNameScope(predicate, keys: keys, addressQuery: addressQuery), excluding: excluding)
        }
        let action = rule["action"] as? String
        if action == "evaluate" {
            guard manualServer(rule["server"], in: c) else { return .unknown }
            var keys: Set<String> = ["action", "server"]
            if let cache = rule["disable_optimistic_cache"] {
                guard manualTrue(cache) else { return .unknown }
                keys.insert("disable_optimistic_cache")
            }
            return scope(rule, keys: keys, addressQuery: true)
        }
        if action == "respond" {
            guard manualTrue(rule["match_response"]) else { return .unknown }
            return scope(rule, keys: ["action", "match_response"], addressQuery: true)
        }
        if rule["disable_cache"] != nil {
            guard rule["action"] == nil, manualTrue(rule["disable_cache"]),
                  manualServer(rule["server"], in: c) else { return .unknown }
            return scope(rule, keys: ["server", "disable_cache"])
        }
        if let rules = rule["rules"] as? [[String: Any]],
           rules.contains(where: { $0["match_response"] != nil || $0["ip_accept_any"] != nil }) {
            let responseKeys: Set<String> = ["match_response", "ip_accept_any"]
            guard Set(rule.keys) == ["type", "mode", "rules", "server", "rewrite_ttl"],
                  rule["type"] as? String == "logical", rule["mode"] as? String == "and",
                  rule["server"] as? String == "fake", let ttl = rule["rewrite_ttl"] as? NSNumber,
                  CFGetTypeID(ttl) != CFBooleanGetTypeID(), ttl.doubleValue == 1,
                  rules.count == 2, Set(rules[1].keys) == responseKeys,
                  manualTrue(rules[1]["match_response"]), manualTrue(rules[1]["ip_accept_any"])
            else { return .unknown }
            return scope(rules[0], keys: [], addressQuery: true)
        }
        return .legacy
    }

    private static func manualResolve(_ original: [String: Any], in c: Config) -> ManualCheck {
        let (rule, excluding) = ConfigVet.previewCarve(original)
        guard rule["action"] as? String == "resolve",
              rule["disable_optimistic_cache"] != nil || (rule["strategy"] != nil && manualServer(rule["server"], in: c))
        else { return .legacy }
        guard manualServer(rule["server"], in: c), rule["strategy"] as? String == "ipv4_only",
              rule["inbound"] as? String == "tun" else { return .unknown }
        var keys: Set<String> = ["action", "server", "strategy", "inbound"]
        if let cache = rule["disable_optimistic_cache"] {
            guard manualTrue(cache) else { return .unknown }
            keys.insert("disable_optimistic_cache")
        }
        return carvedScope(manualNameScope(rule, keys: keys), excluding: excluding)
    }

    /// One of the rules `Compiler.netbirdDNS` builds around an A query for a NetBird peer domain.
    private static func netbirdAsk(_ rule: [String: Any]) -> Bool {
        (rule["server"] as? String ?? "dns-netbird") == "dns-netbird" && (rule["rules"] as? [[String: Any]])?.contains {
            Set($0.keys) == ["inbound", "query_type"] && $0["query_type"] as? [String] == ["A"]
        } == true
    }

    private static func strings(_ value: Any?) -> [String] {
        (value as? [String]) ?? ((value as? String).map { [$0] } ?? [])
    }

    /// A TCP connection to port 443 from `process` (nil: none found) to `name` or to `address`. The name is first looked
    /// up as the system resolver asks for every app (with no program to match): refused or not found, nothing connects
    /// (rejected); a stand-in address, and the connection carries the name to the website rules; a real one from a
    /// resolver of its own (the tailnet's, the local network's), and it goes to that address by no name. Nil when a rule
    /// holds something this walk doesn't know.
    static func connect(_ c: Config, process given: String?, name looked: String?, address: String = publicAddress) -> Outcome? {
        var ip = looked == nil ? address : fakeAddress
        var resolver: String?
        var qtype: String?, process = given, name = looked
        /// Whether `r` matches; nil when it holds a condition this walk can't judge.
        func matches(_ r: [String: Any]) -> Bool? {
            var hit = true
            // A rule's name conditions are one: any of them matching is enough, as in the engine.
            if let sites = r[Config.websites] as? Set<String> {
                hit = name.map { SiteMatch.match($0, sites) != nil } == true
            } else if r["domain"] != nil || r["domain_suffix"] != nil {
                let exact = strings(r["domain"]).contains { $0.lowercased() == name }
                let suffix = strings(r["domain_suffix"]).contains { s in name.map { n in s.hasPrefix(".") ? n.hasSuffix(s) : (n == s || n.hasSuffix("." + s)) } == true }
                hit = name != nil && (exact || suffix)
            }
            for (k, v) in r {
                switch k {
                case "action", "outbound", "server", "no_drop", "rewrite_ttl", "strategy", "rcode", "invert", "mode": continue
                case "type": guard v as? String == "logical" else { return nil }
                case "rules":
                    let subs = (v as? [[String: Any]]) ?? []
                    var results: [Bool] = []
                    for sub in subs { guard let m = matches(sub) else { return nil }; results.append(m) }
                    hit = hit && (r["mode"] as? String == "or" ? results.contains(true) : results.allSatisfy { $0 })
                case "inbound": hit = hit && strings(v).contains("tun")
                case "query_type": hit = hit && qtype.map { strings(v).contains($0) } == true
                case "auth_user", "protocol": hit = false
                case "ip_version": hit = hit && (v as? Int) == 4
                case "network": hit = hit && strings(v).contains("tcp")
                case "port": hit = hit && ((v as? [Int])?.contains(443) ?? ((v as? Int) == 443))
                case "ip_cidr": hit = hit && strings(v).contains { contains($0, ip) }
                case "process_path_regex":
                    hit = hit && process.map { c.matches(strings(v), $0) } == true
                case "domain", "domain_suffix", Config.websites: continue
                default: return nil
                }
            }
            return hit != (r["invert"] as? Bool == true)
        }
        func outcome(_ tag: String) -> Outcome {
            let exit: Outcome.Exit = tag == "direct" ? .direct : tag == "home-wg" ? .home : .tunnel(tag)
            guard looked != nil else { return Outcome(exit: exit, resolver: nil) }
            let tag = resolver ?? c.defaultResolver, answers = kind(c, tag)
            return Outcome(exit: exit, resolver: answers, filterWay: answers == .filter ? filterWay(c, tag) : nil)
        }
        if looked != nil {
            qtype = "A"
            var answer: String? = nil
            process = nil
            for r in c.dns {
                // NetBird's peer names are asked and then judged by the answer; the walk takes it that the server answers
                // inside NetBird, which is the plain rule that ends each group.
                if netbirdAsk(r) { continue }
                switch manualDNS(r, in: c) {
                case .unknown: return nil
                case .scope(let predicate):
                    // A disjoint rule has no effect; a matching one needs evidence this offline walk lacks.
                    guard matches(predicate) == false else { return nil }
                    continue
                case .legacy: break
                }
                guard let hit = matches(r) else { return nil }
                guard hit else { continue }
                answer = r["action"] as? String == "predefined" ? "" : r["server"] as? String ?? ""
                break
            }
            process = given
            qtype = nil
            switch answer ?? c.dnsFinal {
            case "": return Outcome(exit: .rejected)
            case "fake": break
            case let server: resolver = server; name = nil; ip = publicAddress
            }
        }
        for r in c.rules {
            switch manualResolve(r, in: c) {
            case .unknown: return nil
            case .scope(let predicate):
                // Do not substitute the generic public address for a query through a specific Home resolver.
                guard matches(predicate) == false else { return nil }
                continue
            case .legacy: break
            }
            guard let hit = matches(r) else { return nil }
            guard hit else { continue }
            if let o = r["outbound"] as? String { return outcome(o) }
            switch r["action"] as? String {
            case "reject": return Outcome(exit: .rejected)
            case "resolve":
                guard name != nil else { continue }
                resolver = (r["server"] as? String) ?? c.defaultResolver
                ip = publicAddress
            case "sniff", "route-options": continue
            default: return nil
            }
        }
        return outcome(c.final)
    }

    /// Whose resolver the DNS server `tag` is.
    private static func kind(_ c: Config, _ tag: String) -> Outcome.Resolver {
        if tag == "dns-filter" { return .filter }
        if tag == "local" { return .local }
        guard let d = c.servers[tag] else { return .route }
        // The filter is written with its own port (and TLS or a path); a route's resolver with neither.
        if d["server_port"] != nil { return .filter }
        if let a = d["server"] as? String, c.blocking.contains(a) { return .provider }
        return .route
    }

    private static func filterWay(_ c: Config, _ tag: String) -> Outcome.Way? {
        guard let d = c.servers[tag] else { return nil }
        if let detour = d["detour"] as? String, detour != "direct" { return .tunnel }
        // One whose own name is refused is never asked.
        if let boot = d["domain_resolver"] as? String, c.servers[boot]?["type"] as? String == "hosts" { return nil }
        return c.filterMayBeInside ? nil : .direct
    }

    private static func contains(_ cidr: String, _ ip: String) -> Bool {
        guard !cidr.contains(":"), !ip.contains(":"), let n = Compiler.canonical(cidr), let bits = n.split(separator: "/").last else { return false }
        return Compiler.canonical("\(ip)/\(bits)") == n
    }

    /// A path inside what `pattern` matches: a bundle's executable, or a tool itself.
    static func samplePath(_ pattern: String) -> String? {
        var p = pattern
        if p.hasPrefix("(?i)") { p.removeFirst(4) }
        guard p.hasPrefix("^") else { return nil }
        p.removeFirst()
        let bundle = p.hasSuffix("/")
        guard bundle || p.hasSuffix("$") else { return nil }
        p.removeLast()
        // Undo NSRegularExpression.escapedPattern: a backslash escapes the character after it.
        var out = "", escaped = false
        for ch in p {
            if escaped { out.append(ch); escaped = false } else if ch == "\\" { escaped = true } else { out.append(ch) }
        }
        return bundle ? out + "/Contents/MacOS/main" : out
    }

    // MARK: What gets weaker

    /// One app, website or home address whose connection protects less after the restore, and how.
    enum Loss: Equatable, Sendable, CaseIterable { case unblocked, toDirect, lookups, filter, providerBlocking, homeDirect }

    static func loss(_ was: Outcome, _ now: Outcome) -> Loss? {
        if was.exit == .rejected { return now.exit == .rejected ? nil : .unblocked }
        if now.exit == .rejected { return nil }
        if was.exit != .direct, now.exit == .direct { return .toDirect }
        if was.resolver == .filter, now.resolver != .filter { return .filter }
        if was.filterWay == .tunnel, now.filterWay == .direct { return .lookups }
        if was.resolver == .provider, now.resolver != .provider, now.resolver != .filter { return .providerBlocking }
        return nil
    }

    /// What a restore from `current` to `next` changes for the worse, item by item; nil when either setup can't be
    /// compiled (the caller then has no way to tell, and says so its own way).
    struct Losses: Equatable, Sendable {
        var defaultRoute: Loss?
        /// Per app key, per website name (a name and the probe under it count once), per home address.
        var apps: [String: Loss] = [:], sites: [String: Loss] = [:], home: [String: Loss] = [:]
        /// Websites whose loss is only that of a tailnet's domain under them, not of the website itself.
        var partly: Set<String> = []
        /// Too much to walk every website from every kind of app: a loss only some apps see may not be here.
        var limited = false
        /// Addresses of NetBird's networks that go Direct instead of through NetBird.
        var netbird: Set<String> = []
        /// Websites whose own rule or name lookup changes, but where they go before or after can't be told.
        var unknownSites: Set<String> = []
    }

    /// What could not be established for the sampled scopes. An incomplete row may still have a confirmed loss.
    struct Coverage: Equatable, Sendable {
        var unknownDefault = false
        var unknownApps: Set<String> = []
        var unsampledAppPatterns: Set<String> = []
        var unknownSites: Set<String> = []
        /// A site loses protection, but an unknown ordinary outcome prevents telling whether the loss is site-specific.
        var uncertainSiteAttribution: Set<String> = []
        var unknownHome: Set<String> = []
        var limitedSiteSampling = false
        var omittedManualSuffixes: Set<String> = []
        var unsampledHomeRanges: Set<String> = []

        var isComplete: Bool { incomplete.isEmpty }

        var incomplete: [RestoreComparison.Reason] {
            var reasons: [RestoreComparison.Reason] = []
            if unknownDefault { reasons.append(.defaultRoute) }
            reasons += unknownApps.sorted().map(RestoreComparison.Reason.app)
            reasons += unsampledAppPatterns.sorted().map(RestoreComparison.Reason.unsampledAppPattern)
            reasons += unknownSites.sorted().map(RestoreComparison.Reason.site)
            reasons += uncertainSiteAttribution.sorted().map(RestoreComparison.Reason.siteAttribution)
            if limitedSiteSampling { reasons.append(.limitedSiteSampling) }
            reasons += omittedManualSuffixes.sorted().map(RestoreComparison.Reason.manualSuffix)
            reasons += unknownHome.sorted().map(RestoreComparison.Reason.homeAddress)
            reasons += unsampledHomeRanges.sorted().map(RestoreComparison.Reason.unsampledHomeRange)
            return reasons
        }
    }

    /// How bad a loss is, so the worst of several (an app's copies, a website seen from several apps) is the one kept.
    private static func rank(_ l: Loss?) -> Int { switch l { case .unblocked: 5; case .toDirect, .homeDirect: 4; case .filter: 3; case .providerBlocking: 2; case .lookups: 1; case nil: 0 } }

    /// The most walks one comparison makes: every app, website and address is walked at least once whatever this
    /// says; websites are walked from every kind of app only while this allows.
    static let maxWalks = 20_000

    private static func appKeys(_ current: Setup, _ next: Setup) -> Set<String> {
        Set(current.apps.keys).union(next.apps.keys).union(current.prefs.effectiveFilter.apps.keys).union(next.prefs.effectiveFilter.apps.keys)
    }

    static func losses(_ current: Setup, _ next: Setup, apps given: [String: [String]]? = nil, nbNets: Compiler.NbNets = .init()) -> Losses? {
        let keys = appKeys(current, next)
        let proxyPrograms = Set((current.routes + next.routes).compactMap { $0.socks5?.proxyApp })
        // When the catalog was consulted, a proxy companion with no match is absent.
        let fallback = given == nil ? keys.union(proxyPrograms) : keys.subtracting(proxyPrograms)
        let all = (given ?? [:]).merging(patterns(fallback.subtracting(given?.keys.map { $0 } ?? []))) { a, _ in a }
        // Apps the compiler can't tell apart (the same choice and filter switch on both sides, one copy, none inside
        // another's bundle or around one) go the same way: one of each is compiled and walked, and stands for the rest.
        let nested = nesting(all)
        var stands: [String: String] = [:], groups: [String: String] = [:]
        for key in all.keys.sorted() {
            // The compiler needs each proxy's own program, even when it shares another app's saved route and filter.
            guard !proxyPrograms.contains(key), !nested.contains(key), all[key]?.count == 1 else { stands[key] = key; continue }
            let f = (current.prefs.effectiveFilter.apps[key], next.prefs.effectiveFilter.apps[key])
            let kind = "\(current.apps[key] ?? "-")|\(next.apps[key] ?? "-")|\(String(describing: f.0))|\(String(describing: f.1))"
            if groups[kind] == nil { groups[kind] = key }
            stands[key] = groups[kind]
        }
        let apps = all.filter { stands[$0.key] == $0.key }
        guard let was = compile(current.keeping(apps.keys), apps: apps, nbNets: nbNets), let now = compile(next.keeping(apps.keys), apps: apps, nbNets: nbNets) else { return nil }
        let compared = compare(current, next, before: was, after: now, apps: apps, nbNets: nbNets, mode: .legacy)
        guard !compared.coverage.unknownDefault else { return nil }
        var out = compared.losses
        out.limited = compared.coverage.limitedSiteSampling
        // Not known, and something that decides it changes: the website's own rule, or who looks up its name (a local name on
        // it or above it). A local name inside a website that changes is not walked at all, so its website counts too.
        let changed = Set(Set(current.prefs.dnsRules).symmetricDifference(next.prefs.dnsRules).map(\.names))
        let around = Set(changed.compactMap { name in SiteMatch.nearest(name) { $0 != name && (current.sites[$0] != nil || next.sites[$0] != nil) } })
        out.unknownSites = compared.coverage.unknownSites.filter { site in
            current.sites[site] != next.sites[site] || SiteMatch.nearest(site) { changed.contains($0) } != nil
        }.union(around).filter { out.sites[$0] == nil || out.sites[$0] == .lookups }
        for (key, stand) in stands where stand != key { out.apps[key] = out.apps[stand] }
        return out
    }

    /// Compare already compiled fixture inputs. Coverage and confirmed effects are independent, and neither
    /// establishes a result for traffic outside these probes.
    static func comparison(_ current: Setup, _ next: Setup, before was: Config, after now: Config,
                           apps: [String: [String]]) -> RestoreComparison {
        let result = compare(current, next, before: was, after: now, apps: apps, mode: .detailed)
        return RestoreComparison(losses: result.losses, coverage: result.coverage,
                                 ruleChanges: ruleChanges(from: current.prefs.dnsRules, to: next.prefs.dnsRules))
    }

    /// The saved endings for each restore line, in the same order as the Android preview.
    static func ruleChanges(from before: [DnsRule], to after: [DnsRule]) -> [RestoreComparison.RuleChange] {
        let beforeEndings = Set(before.map(\.names))
        let afterEndings = Set(after.map(\.names))
        let added = after.map(\.names).filter { !beforeEndings.contains($0) }
        let removed = before.map(\.names).filter { !afterEndings.contains($0) }
        let changed = after.compactMap { rule -> String? in
            guard let old = before.first(where: { $0.names == rule.names }), old != rule else { return nil }
            return rule.names
        }
        var changes: [RestoreComparison.RuleChange] = []
        if !added.isEmpty { changes.append(.added(added)) }
        if !removed.isEmpty { changes.append(.removed(removed)) }
        if !changed.isEmpty { changes.append(.changed(changed)) }
        return changes
    }

    private enum ComparisonMode { case legacy, detailed }

    private static func processPatterns(in rules: [[String: Any]]) -> Set<String> {
        var patterns: Set<String> = []
        for rule in rules {
            patterns.formUnion(strings(rule["process_path_regex"]))
            if let children = rule["rules"] as? [[String: Any]] {
                patterns.formUnion(processPatterns(in: children))
            }
        }
        return patterns
    }

    /// Fixture builders can pass manual rules straight to the compiler, outside the saved setup.
    private static func manualSuffixes(in config: Config) -> Set<String> {
        let decisions = config.dns.map { manualDNS($0, in: config) } + config.rules.map { manualResolve($0, in: config) }
        func endings(_ predicate: [String: Any]) -> [String] {
            strings(predicate["domain_suffix"]) + ((predicate["rules"] as? [[String: Any]]) ?? []).flatMap(endings)
        }
        var names = Set(decisions.flatMap { decision in
            guard case .scope(let predicate) = decision else { return [String]() }
            return endings(predicate)
        })
        for original in config.dns {
            // Local names without a resolver, and names held by the restrictive previews.
            let (rule, excluding) = ConfigVet.previewCarve(original)
            let unplaced = Set(rule.keys) == ["domain_suffix", "action"] && rule["action"] as? String == "reject"
            let held = Set(rule.keys) == ["domain_suffix", "action", "rcode"]
                && rule["action"] as? String == "predefined" && rule["rcode"] as? String == "REFUSED"
            guard unplaced || held, let suffixes = rule["domain_suffix"] as? [String] else { continue }
            names.formUnion((suffixes + [excluding].compactMap { $0 }).filter { DnsRules.canonical($0) == $0 })
        }
        return names
    }

    private static func compare(_ current: Setup, _ next: Setup, before was: Config, after now: Config,
                                apps: [String: [String]], nbNets: Compiler.NbNets = .init(), mode: ComparisonMode) -> (losses: Losses, coverage: Coverage) {
        func pair(_ process: String?, _ name: String?, _ address: String = publicAddress) -> (Outcome, Outcome)? {
            guard let a = connect(was, process: process, name: name, address: address), let b = connect(now, process: process, name: name, address: address) else { return nil }
            return (a, b)
        }
        var out = Losses()
        var coverage = Coverage()
        let appPatterns = apps.values.flatMap { $0 } + [selfPattern]
        if mode == .detailed {
            let companions = (current.routes + next.routes).compactMap { $0.socks5?.proxyApp }
            coverage.unknownApps = appKeys(current, next).union(companions).subtracting(apps.keys)
            // Compiled rules can group copies or several apps without preserving the app keys.
            // The compiler also uses "." to check for any process, so it needs no separate sample.
            let compiled = processPatterns(in: was.rules + was.dns + now.rules + now.dns)
            coverage.unsampledAppPatterns = compiled.subtracting(appPatterns + ["."])
        }
        let other = outsideName([current, next])
        let program = outsideProgram(appPatterns, in: was)
        var kinds: [String: String] = [:]
        var unknownOrdinary: Set<String> = []
        let hasOrdinaryProgram = mode == .legacy || !was.matches(appPatterns, program)
        if hasOrdinaryProgram, let d = pair(program, other) {
            out.defaultRoute = loss(d.0, d.1)
            kinds["\(d.0)|\(d.1)"] = program
        } else {
            coverage.unknownDefault = true
            if mode == .legacy { return (out, coverage) }
            unknownOrdinary.insert(program)
        }
        // Every copy of every app (a bundle can be installed in more than one place, or inside another), the worst kept.
        // Copies that go the same way before and after are one kind of app, for the websites below.
        var paths: Set<String> = []
        // What each walked program loses on its own: a website seen from it says only what is the website's.
        var own: [String: Loss] = [:]
        own[program] = out.defaultRoute
        for (key, patterns) in apps.sorted(by: { $0.key < $1.key }) {
            var worst: Loss?
            let samples = patterns.compactMap { pattern -> String? in
                guard let path = samplePath(pattern), mode == .legacy || was.matches([pattern], path) else { return nil }
                return path
            }
            if samples.isEmpty || samples.count != patterns.count { coverage.unknownApps.insert(key) }
            for path in Set(samples).sorted() {
                if mode == .detailed { paths.insert(path) }
                guard let o = pair(path, other) else {
                    coverage.unknownApps.insert(key)
                    if mode == .detailed { unknownOrdinary.insert(path) }
                    continue
                }
                let l = loss(o.0, o.1)
                if rank(l) > rank(worst) { worst = l }
                let kind = "\(o.0)|\(o.1)"
                if mode == .detailed || kinds[kind] == nil {
                    // A name-specific rule in a precompiled input may distinguish otherwise equal programs.
                    own[path] = l
                }
                if kinds[kind] == nil { kinds[kind] = path }
            }
            out.apps[key] = worst
        }
        // Every name with a website rule on either side, and one under it, from every kind of app: a website rule
        // comes before its app's route, so a name given Direct takes an app on a VPN there too.
        // Every saved one, applied or not: whether its name's own resolver comes first is the walk's to find.
        let names = Set(current.sites.keys).union(next.sites.keys).filter(Sites.isClean).sorted()
        if mode == .detailed {
            for (setup, config) in [(current, was), (next, now)] {
                let emitted = manualSuffixes(in: config)
                // A probe for a parent website can miss a narrower manual suffix altogether.
                coverage.omittedManualSuffixes.formUnion(emitted.subtracting(names))
                coverage.omittedManualSuffixes.formUnion(Set(setup.prefs.dnsRules.map(\.names)).subtracting(emitted))
            }
        }
        let representatives = [program] + kinds.values.filter { $0 != program }.sorted()
        let programs = mode == .legacy ? representatives : [program] + paths.filter { $0 != program }.sorted()
        // A tailnet's own domain under a saved website (example.org above corp.example.org) is probed too: whether its
        // names get an answer of their own can change with the restore while the website doesn't. Its apex and a name in
        // it no saved website covers, said once, for the closest website above it.
        let saved = Set(names)
        var subtrees: [String: [String]] = [:]
        let domains = Set([Sites.tailnet(of: current), Sites.tailnet(of: next)].compactMap { $0 })
        for domain in domains {
            guard let closest = names.filter({ $0 != domain && Sites.under(domain, $0) }).max(by: { $0.count < $1.count }) else { continue }
            let inside = names.filter { Sites.under($0, domain) }
            let child = (0...inside.count).lazy.map { "zz-check\($0 == 0 ? "" : String($0)).\(domain)" }.first { c in !inside.contains { Sites.under(c, $0) } }
            subtrees[closest, default: []] += (saved.contains(domain) ? [] : [domain]) + [child].compactMap { $0 }
        }
        // Websites the same rules decide on both sides go the same way, as apps do above: one of each is walked and stands
        // for the rest. Not one another kind of rule names, or a name above it; those under one are a group of their own.
        // So a backup can't hide a website's loss among thousands of names that need no walk.
        var stands: [String: String] = [:]
        if mode == .legacy {
            let others = was.otherNames.union(now.otherNames)
            var above: Set<String> = []
            for other in others { _ = SiteMatch.nearest(other) { above.insert($0); return false } }
            var groups: [[String?]: String] = [:]
            // A rule that isn't applied (a route for a name on the own network) leaves its name to the one above it.
            let rulesWas = Sites.applied(current), rulesNow = Sites.applied(next)
            func way(_ name: String, _ rules: [String: String]) -> String? { SiteMatch.nearest(name) { rules[$0] != nil }.flatMap { rules[$0] } }
            func own(_ name: String, _ s: Setup) -> String? { Sites.ownNetwork(name, tailnet: Sites.tailnet(of: s)).map { "\($0)" } }
            for name in names where subtrees[name] == nil && !above.contains(name) {
                let kind = [way(name, rulesWas), way(name, rulesNow), SiteMatch.match(name, others), own(name, current), own(name, next)]
                if let stand = groups[kind] { stands[name] = stand } else { groups[kind] = name }
            }
        }
        let walked = names.filter { stands[$0] == nil }
        func fitsSiteBudget(_ programs: [String]) -> Bool { walked.count * 2 * programs.count <= maxWalks }
        coverage.limitedSiteSampling = !fitsSiteBudget(programs)
        let fromApps: [String]
        if !coverage.limitedSiteSampling {
            fromApps = programs
        } else if mode == .detailed, fitsSiteBudget(representatives) {
            fromApps = representatives
        } else {
            fromApps = [program]
        }
        for name in walked {
            // A name under it that no more specific website and no tailnet domain covers: the website's own.
            let inTailnet = domains.contains { Sites.under(name, $0) }
            let child = inTailnet ? "zz-check." + name : (0...saved.count + domains.count).lazy.map { "zz-check\($0 == 0 ? "" : String($0)).\(name)" }.first { c in
                !saved.contains(c) && !domains.contains { Sites.under(c, $0) }
            } ?? "zz-check." + name
            func worst(_ probes: [String]) -> Loss? {
                var worst: Loss?
                for probe in probes {
                    for from in fromApps {
                        guard let o = pair(from, probe) else { coverage.unknownSites.insert(name); continue }
                        let l = loss(o.0, o.1)
                        // The app's own change (unblocked, say) is said for the app, not again for each website it opens.
                        if l == own[from] ?? nil { continue }
                        if l != nil, unknownOrdinary.contains(from) { coverage.uncertainSiteAttribution.insert(name) }
                        if rank(l) > rank(worst) { worst = l }
                    }
                }
                return worst
            }
            let whole = worst([name, child]), part = worst(subtrees[name] ?? [])
            // Only the tailnet's names under it change: said as part of the website, not the whole of it.
            if rank(part) > rank(whole) { out.sites[name] = part; out.partly.insert(name) } else { out.sites[name] = whole }
        }
        for (name, stand) in stands {
            out.sites[name] = out.sites[stand]
            if coverage.unknownSites.contains(stand) { coverage.unknownSites.insert(name) }
        }
        // The edges of every home range either setup reaches through a tunnel (its first and last address: a range
        // narrowed at either end shows there), and one on the local network.
        let ranges = [current, next].flatMap { s in (s.home.tailscale ? s.home.subnets : []) + (s.home.wg.map(Compiler.homeCidrs) ?? []) }
        let mesh = Set([current, next].flatMap { Compiler.nbHome($0, nbNets).all }.flatMap(edges))
        let addresses = Set(ranges.flatMap(edges) + ["192.168.1.20"]).union(mesh)
        if mode == .detailed {
            let routedHomeRanges = (was.rules + now.rules).flatMap { rule -> [String] in
                guard let exit = rule["outbound"] as? String, exit == "home-wg" || exit == Compiler.tsTag else { return [] }
                return strings(rule["ip_cidr"])
            }
            coverage.unsampledHomeRanges = Set((ranges + routedHomeRanges).compactMap { range in
                guard let network = Compiler.canonical(range), let bits = network.split(separator: "/").last.flatMap({ Int($0) })
                else { return range }
                let size = UInt64(1) << (32 - bits)
                if size > addresses.count { return network }
                return addresses.lazy.filter { contains(network, $0) }.count < size ? network : nil
            })
        }
        for address in addresses.sorted() {
            // Through the home tunnel (or the tailnet) before, Direct after.
            guard let o = pair(program, nil, address) else { coverage.unknownHome.insert(address); continue }
            if o.0.exit == .tunnel(Compiler.nbTag), o.1.exit == .direct, mesh.contains(address) { out.netbird.insert(address) }
            guard o.0.exit == .home || o.0.exit == .tunnel(Compiler.tsTag), o.1.exit == .direct else { continue }
            out.home[address] = .homeDirect
        }
        return (out, coverage)
    }

    /// The apps whose patterns lie inside another's bundle, or hold another's: found by walking up each path, not by
    /// comparing every pair.
    private static func nesting(_ apps: [String: [String]]) -> Set<String> {
        var owner: [String: String] = [:]
        for (key, patterns) in apps { for p in patterns where p.hasSuffix("/") { if let path = samplePath(p) { owner[String(path.dropLast("/Contents/MacOS/main".count)).lowercased()] = key } } }
        var out: Set<String> = []
        for (key, patterns) in apps {
            for p in patterns {
                guard let path = samplePath(p)?.lowercased() else { out.insert(key); continue }
                var up = (path as NSString).deletingLastPathComponent
                // A bundle's own sample lies inside itself: start above the bundle.
                if p.hasSuffix("/") { up = ((up as NSString).deletingLastPathComponent as NSString).deletingLastPathComponent }
                while up.count > 1 {
                    if let o = owner[up], o != key { out.insert(key); out.insert(o) }
                    up = (up as NSString).deletingLastPathComponent
                }
            }
        }
        return out
    }

    // MARK: NetBird

    /// What a restore changes about NetBird that the walk can't tell: its DNS switch, and an exit that is another device.
    /// A device is its network ID, so the same one under another route id is no change.
    static func netbirdChanges(_ current: Setup, _ next: Setup) -> [String] {
        var out: [String] = []
        if current.prefs.netbirdDns != next.prefs.netbirdDns {
            out.append("In Local names, \"Use your NetBird network's rules\" is turned \(next.prefs.netbirdDns ? "on" : "off").")
        }
        func short(_ s: String) -> String { s.count <= 60 ? s : "…" + s.suffix(59) }
        func devices(_ was: Route, _ now: Route) -> String {
            let names = (short(now.nbName ?? now.nbExit ?? ""), short(was.nbName ?? was.nbExit ?? ""))
            let (to, from) = names.0 != names.1 ? names : (short(now.nbExit ?? ""), short(was.nbExit ?? ""))
            return "\(to) instead of \(from)"
        }
        for n in next.routes where n.nbExit != nil {
            guard let c = current.route(n.id), c.nbExit != nil, c.nbExit != n.nbExit else { continue }
            out.append("\"\(short(n.name))\" exits through another NetBird device: \(devices(c, n)).")
        }
        // NetBird's one exit in use: the routes on another node are blocked.
        func exits(_ s: Setup) -> [String: Route] {
            let used = Compiler.netbirdExitChoice(s, s.activeRoutes)?.nbExit
            return Dictionary(s.activeRoutes.filter { $0.nbExit != nil && $0.nbExit == used && $0.via == nil }.map { ($0.id, $0) }) { a, _ in a }
        }
        let before = exits(current), after = exits(next)
        func moved(_ a: String, _ b: String) -> (Route, Route)? {
            guard a != b, let was = before[a], let now = after[b], was.nbExit != now.nbExit else { return nil }
            return (was, now)
        }
        let main = moved(current.defaultRoute, next.defaultRoute)
        let apps = Set(current.apps.keys).union(next.apps.keys).sorted().compactMap { moved(current.routeOf($0), next.routeOf($0)) }
        let was = Sites.applied(current), now = Sites.applied(next)
        func way(_ rules: [String: String], _ name: String) -> String? { SiteMatch.nearest(name) { rules[$0] != nil }.flatMap { rules[$0] } }
        let sites = Set(was.keys).union(now.keys).sorted().compactMap { name in
            way(was, name).flatMap { a in way(now, name).flatMap { moved(a, $0) } }
        }
        if let first = main ?? apps.first ?? sites.first {
            func count(_ n: Int, _ noun: String) -> String? { n == 0 ? nil : "\(Units.number(n)) \(noun)\(n == 1 ? "" : "s")" }
            let what = [main == nil ? nil : "the default route", count(apps.count, "app"), count(sites.count, "website")].compactMap { $0 }
            let joined = what.count < 2 ? what.joined() : what.dropLast().joined(separator: ", ") + " and " + what.last!
            let one = (main == nil ? 0 : 1) + apps.count + sites.count == 1
            out.append("\(joined.prefix(1).uppercased() + joined.dropFirst()) \(one ? "exits" : "exit") through another NetBird device: \(devices(first.0, first.1)).")
        }
        return out
    }

    /// The first and last host addresses of an IPv4 range; a /32 or /31 its own addresses.
    static func edges(_ cidr: String) -> [String] {
        guard let n = Compiler.canonical(cidr), !n.contains(":") else { return [] }
        let halves = n.split(separator: "/"), bits = Int(halves[1]) ?? 32
        let parts = halves[0].split(separator: ".").compactMap { UInt32($0) }
        guard parts.count == 4 else { return [] }
        let base = parts[0] << 24 | parts[1] << 16 | parts[2] << 8 | parts[3]
        let last = base | (bits == 0 ? UInt32.max : (UInt32(1) << (32 - bits)) &- 1)
        let ends = bits >= 31 ? [base, last] : [base &+ 1, last &- 1]
        return Set(ends).sorted().map { v in [v >> 24, v >> 16 & 255, v >> 8 & 255, v & 255].map(String.init).joined(separator: ".") }
    }

}

/// Saved rule changes, confirmed weakening and the limits of the same offline restore comparison.
nonisolated struct RestoreComparison: Equatable, Sendable {
    enum Reason: Equatable, Sendable {
        case defaultRoute
        case app(String)
        case unsampledAppPattern(String)
        case site(String)
        case siteAttribution(String)
        case limitedSiteSampling
        case manualSuffix(String)
        case homeAddress(String)
        case unsampledHomeRange(String)
    }

    /// Each case carries the full endings for one counted line in a restore preview.
    enum RuleChange: Equatable, Sendable {
        case added([String])
        case removed([String])
        case changed([String])
    }

    let losses: RestoreTraffic.Losses
    let coverage: RestoreTraffic.Coverage
    let ruleChanges: [RuleChange]

    init(losses: RestoreTraffic.Losses, coverage: RestoreTraffic.Coverage, ruleChanges: [RuleChange] = []) {
        self.losses = losses
        self.coverage = coverage
        self.ruleChanges = ruleChanges
    }

    var incomplete: [Reason] { coverage.incomplete }
    /// No weakening found and no coverage gaps in the scopes this comparison models.
    var isUnchanged: Bool { incomplete.isEmpty && losses == RestoreTraffic.Losses() }
}

nonisolated private extension Setup {
    /// This setup with only the app choices and filter switches of `keys` (the apps that stand for the others).
    func keeping(_ keys: some Collection<String>) -> Setup {
        let k = Set(keys)
        var s = self
        s.apps = apps.filter { k.contains($0.key) }
        s.prefs.filter.apps = prefs.filter.apps.filter { k.contains($0.key) }
        return s
    }
}
