import Foundation

/// "Pause on trusted Wi-Fi": on a Wi-Fi the app vouches for, home devices are reached directly instead of through the
/// Home WireGuard tunnel; everything else stays as it is. The engine never gets a Wi-Fi's name: it is handed `marker`
/// while the app vouches (`WifiTrustGate`), and the config branches on that.
///
/// Only the private home ranges ever leave the tunnel. The branches are one pure step over a finished config (`wrap`):
/// - a rule that sends something into the home tunnel gets one before it: the same match, on a vouched-for Wi-Fi, goes
///   direct, limited to the addresses both the rule and the home ranges cover. Always as ONE address condition: the
///   engine dials only what an address rule covers, and can't do that for two. Nothing in common, or a match that
///   can't be written that way, means no such rule. The rule itself stays, so every public destination stays in the
///   tunnel.
/// - a resolver inside the home ranges, reached through that tunnel, gets a second one reached directly, and every rule
///   that asks it becomes two (vouched-for Wi-Fi, any other network: some only look something up and let the rules go on).
///   A resolver out on the internet is asked through the tunnel as before.
/// So the extension can check such a config exactly (`stripped`, then `wrap` again must give what it was handed), and a
/// config without it is untouched.
nonisolated enum PauseOnWifi {
    static let marker = "unbraid-trusted"
    private static let tunnel = "home-wg"
    private static let suffix = "-lan"
    private static let field = "wifi_ssid"
    /// What a rule does, as against what it matches.
    private static let actions: Set<String> = ["outbound", "action", "server", "strategy", "disable_cache", "rewrite_ttl",
                                               "disable_optimistic_cache", "timeout", "client_subnet", "method", "no_drop", "answer", "override_address",
                                               "override_port", "udp_disable_domain_unmapping"]

    private static func object(_ config: String) -> [String: Any]? {
        (try? JSONSerialization.jsonObject(with: Data(config.utf8))) as? [String: Any]
    }

    static func text(_ root: [String: Any]) -> String? {
        (try? JSONSerialization.data(withJSONObject: root, options: [.sortedKeys, .withoutEscapingSlashes]))
            .flatMap { String(data: $0, encoding: .utf8) }
    }

    /// `config` with the branches for the `home` ranges. One with nothing to branch comes back as it is.
    static func wrap(_ config: String, home: [String]) -> String {
        // Tailscale's own range is no home network's: what goes there stays in the tunnel, on any Wi-Fi.
        let ranges = reduced(home).filter { !covers("100.64.0.0/10", $0) }
        guard !ranges.isEmpty, let root = object(config), let out = branched(root, ranges), let text = text(out) else { return config }
        return text
    }

    /// The home tunnel `config` has, by its server's public key.
    static func homePeer(_ config: String) -> String? {
        let endpoints = object(config)?["endpoints"] as? [[String: Any]]
        let peers = endpoints?.first { $0["tag"] as? String == tunnel }?["peers"] as? [[String: Any]]
        return peers?.first?["public_key"] as? String
    }

    private static func ipv4(_ text: String) -> (UInt32, Int)? {
        let parts = text.split(separator: "/", omittingEmptySubsequences: false)
        let octets = parts.first?.split(separator: ".", omittingEmptySubsequences: false).map { UInt8($0) } ?? []
        let length = parts.count == 2 ? Int(parts[1]) : 32
        guard parts.count <= 2, octets.count == 4, !octets.contains(nil), let length, (0...32).contains(length) else { return nil }
        return (octets.reduce(UInt32(0)) { $0 << 8 | UInt32($1!) }, length)
    }

    /// Whether IPv4 address `address` lies inside one of `ranges`; a name never does.
    private static func inside(_ address: String, _ ranges: [String]) -> Bool {
        guard let (a, l) = ipv4(address), l == 32 else { return false }
        return ranges.contains { ipv4($0).map { b, m in m == 0 || (a ^ b) >> UInt32(32 - m) == 0 } ?? false }
    }

    private static func covers(_ outer: String, _ inner: String) -> Bool {
        guard let (a, l) = ipv4(outer), let (b, m) = ipv4(inner) else { return false }
        return m >= l && (l == 0 || (a ^ b) >> UInt32(32 - l) == 0)
    }

    /// Without doubles and ranges another covers, in one order whatever order they came in.
    private static func reduced(_ list: [String]) -> [String] {
        let all = Set(list)
        return all.filter { r in !all.contains { $0 != r && covers($0, r) && (!covers(r, $0) || $0 < r) } }.sorted()
    }

    /// What both cover: two IPv4 ranges either nest or share nothing.
    private static func common(_ a: [String], _ b: [String]) -> [String] {
        reduced(a.flatMap { x in b.compactMap { y in covers(x, y) ? y : covers(y, x) ? x : nil } })
    }

    private static let addressKeys = ["ip_cidr", "ip_is_private", "rule_set"]
    private static let nameKeys = ["domain", "domain_suffix", "domain_keyword", "domain_regex", "ip_is_private", "rule_set"]

    private static func has(_ value: Any, _ keys: [String]) -> Bool {
        if let a = value as? [Any] { return a.contains { has($0, keys) } }
        guard let o = value as? [String: Any] else { return false }
        return keys.contains { o[$0] != nil } || o.values.contains { has($0, keys) }
    }

    /// The direct rule for a tunnel rule matching `parts`, with exactly one address condition; nil when it can't be
    /// written so, or nothing of it is at home.
    private static func direct(_ parts: [Any], _ does: [String: Any], _ home: [String]) -> [String: Any]? {
        var others: [Any] = [], ranges = home
        func take(_ part: Any) -> Bool {
            guard let p = part as? [String: Any] else { return false }
            if p["type"] as? String == "logical", p["mode"] as? String == "and", p["invert"] == nil, let own = p["rules"] as? [Any] {
                return own.allSatisfy(take)
            }
            guard has(p, addressKeys) else { others.append(p); return true }
            // One plain list, with nothing beside it that widens it: in one rule the engine takes names OR addresses.
            guard p["type"] == nil, p["invert"] == nil, !nameKeys.contains(where: { p[$0] != nil }),
                  let list = p["ip_cidr"] as? [String] else { return false }
            ranges = common(ranges, list)
            let rest = p.filter { $0.key != "ip_cidr" }
            if !rest.isEmpty { others.append(rest) }
            return true
        }
        guard parts.allSatisfy(take), !ranges.isEmpty else { return nil }
        var does = does
        does["outbound"] = "direct"
        return both(others + [["ip_cidr": ranges], [field: [marker]]], does)
    }

    private static func branched(_ root: [String: Any], _ ranges: [String]) -> [String: Any]? {
        var root = root
        guard var dns = root["dns"] as? [String: Any], var route = root["route"] as? [String: Any],
              let servers = dns["servers"] as? [[String: Any]] else { return nil }
        let asked = servers.filter { $0["detour"] as? String == tunnel && inside($0["server"] as? String ?? "", ranges) }
        let home = Set(asked.compactMap { $0["tag"] as? String })
        let filters = servers.filter { ($0["domain_resolver"] as? String).map(home.contains) == true }
        let branchedDNS = home.union(filters.compactMap { $0["tag"] as? String })
        var changed = false
        func twins(_ rules: [[String: Any]]) -> [[String: Any]] {
            rules.flatMap { rule -> [[String: Any]] in
                let (parts, does) = split(rule)
                if rule["outbound"] as? String == tunnel {
                    guard let twin = direct(parts, does, ranges) else { return [rule] }
                    changed = true
                    return [twin, rule]
                }
                guard let server = rule["server"] as? String, branchedDNS.contains(server) else { return [rule] }
                changed = true
                var direct = does
                direct["server"] = server + suffix
                return [both(parts + [[field: [marker]]], direct), both(parts + [[field: [marker], "invert": true]], does)]
            }
        }
        if let rules = route["rules"] as? [[String: Any]] { route["rules"] = twins(rules) }
        var rules = twins(dns["rules"] as? [[String: Any]] ?? [])
        // Lookups no rule takes go to the last resort: it needs its branch too.
        if let last = dns["final"] as? String, branchedDNS.contains(last) {
            rules.append([field: [marker], "server": last + suffix]); changed = true
        }
        guard changed else { return nil }
        if dns["rules"] != nil || !rules.isEmpty { dns["rules"] = rules }
        dns["servers"] = servers + asked.map { server in
            var direct = server
            direct["detour"] = nil
            direct["tag"] = (server["tag"] as? String ?? "") + suffix
            return direct
        } + filters.map { server in
            // Only the lookup of the filter's name changes networks. Its address is still reached the same way.
            var direct = server
            direct["domain_resolver"] = (server["domain_resolver"] as? String ?? "") + suffix
            direct["tag"] = (server["tag"] as? String ?? "") + suffix
            return direct
        }
        root["dns"] = dns; root["route"] = route
        return root
    }

    /// A rule's matches, as the parts of an "and", and what it does.
    private static func split(_ rule: [String: Any]) -> (parts: [Any], does: [String: Any]) {
        let does = rule.filter { actions.contains($0.key) }, match = rule.filter { !actions.contains($0.key) }
        if match["type"] as? String == "logical", match["mode"] as? String == "and", match["invert"] == nil,
           let own = match["rules"] as? [Any] { return (own, does) }
        return (match.isEmpty ? [] : [match], does)
    }

    private static func both(_ parts: [Any], _ does: [String: Any]) -> [String: Any] {
        does.merging(["type": "logical", "mode": "and", "rules": parts]) { $1 }
    }

    /// The rule a branch for every other network was made from; nil for a branch for the vouched-for Wi-Fi.
    private static func original(_ rule: [String: Any]) -> [String: Any]? {
        let (parts, does) = split(rule)
        guard let last = parts.last as? [String: Any], last["invert"] as? Bool == true, mentions(last) else { return nil }
        let rest = Array(parts.dropLast())
        if rest.count == 1, let only = rest[0] as? [String: Any] { return does.merging(only) { $1 } }
        return rest.isEmpty ? does : both(rest, does)
    }

    /// Whether the Wi-Fi field stands anywhere in `config`.
    static func goesByWifi(_ config: String) -> Bool { object(config).map(mentions) ?? false }

    /// The home ranges the direct rules were made for: all they name together (the home network's own rule names all).
    private static func ranges(_ rules: [Any]) -> [String] {
        reduced(rules.compactMap { $0 as? [String: Any] }.filter { $0["outbound"] as? String == "direct" && mentions($0) }
            .flatMap { ($0["rules"] as? [[String: Any]] ?? []).flatMap { $0["ip_cidr"] as? [String] ?? [] } })
    }

    private static func mentions(_ value: Any) -> Bool {
        if let a = value as? [Any] { return a.contains(where: mentions) }
        guard let o = value as? [String: Any] else { return false }
        return o.keys.contains { $0.lowercased() == field } || o.values.contains(where: mentions)
    }

    /// A config that has branches, without them: what every other check reads. Nil when it has none.
    static func stripped(_ config: String) -> (rest: String, whole: String, home: [String])? {
        guard var root = object(config), mentions(root), var dns = root["dns"] as? [String: Any],
              var route = root["route"] as? [String: Any], let whole = text(root) else { return nil }
        func restored(_ rules: [Any]) -> [Any] {
            rules.compactMap { rule -> Any? in
                guard mentions(rule) else { return rule }
                return (rule as? [String: Any]).flatMap(original)
            }
        }
        let homeRanges = ranges(route["rules"] as? [Any] ?? [])
        if let rules = route["rules"] as? [Any] { route["rules"] = restored(rules) }
        if let rules = dns["rules"] as? [Any] { dns["rules"] = restored(rules) }
        if let servers = dns["servers"] as? [[String: Any]] {
            let home = Set(servers.filter { $0["detour"] as? String == tunnel }.compactMap { $0["tag"] as? String })
            let filters = servers.filter { ($0["domain_resolver"] as? String).map(home.contains) == true }
            let originals = home.union(filters.compactMap { $0["tag"] as? String })
            dns["servers"] = servers.filter { s in !originals.contains { s["tag"] as? String == $0 + suffix } }
        }
        root["dns"] = dns; root["route"] = route
        guard let rest = text(root) else { return nil }
        return (rest, whole, homeRanges)
    }
}

/// Whether the engine may be told the Wi-Fi is trusted. Only the running app can say so, for the network the extension
/// sees now, on the Wi-Fi interface the engine itself goes by; any change of network, sleep, the app going away, or
/// silence from it ends that. Any doubt is "not trusted".
nonisolated struct WifiTrustGate: Sendable {
    /// How long one vouch holds without another: the app repeats it well inside this. Sleep counts.
    static let lease: Duration = .seconds(30)
    /// Counts networks: a vouch names the one it looked at.
    private(set) var epoch = 1
    private(set) var voucher: UUID?
    private var until = ContinuousClock.Instant.now
    private var network: String?
    /// The default interface when it is Wi-Fi.
    private var wifi: String?
    /// The home tunnel of the engine that runs (`PauseOnWifi.homePeer`), nil while none does or it is being replaced.
    private var home: String?
    private var asleep = false

    /// Read against the lease itself: a late timer never keeps a trust alive.
    func trusted(now: ContinuousClock.Instant = .now) -> Bool { voucher != nil && now < until }

    /// What the extension sees of its network; nil while it has none. `wifi`: its default interface, if that is Wi-Fi.
    /// True when a trust was withdrawn.
    mutating func network(_ identity: String?, wifi: String?) -> Bool {
        guard identity != network || wifi != self.wifi || identity == nil else { return false }
        network = identity
        self.wifi = wifi
        return changed()
    }

    /// Anything after which the network may be another. True when a trust was withdrawn.
    mutating func changed() -> Bool {
        epoch += 1
        defer { voucher = nil }
        return voucher != nil
    }

    /// The engine that runs reaches [home]. A word given for another home ends. True when a trust was withdrawn.
    mutating func runs(_ home: String?) -> Bool {
        guard home != self.home else { return false }
        self.home = home
        return changed()
    }

    mutating func sleep() -> Bool { asleep = true; return changed() }
    /// A vouch from before the sleep never counts after it: it names an older network.
    mutating func wake() -> Bool { asleep = false; return changed() }

    /// The app's word for network `epoch`, read on `interface`, trusted for the home tunnel `home`. False word, or about
    /// another network or home, only takes trust away.
    mutating func vouch(epoch: Int, home: String, interface: String, trusted: Bool, by app: UUID, now: ContinuousClock.Instant = .now) -> (holds: Bool, changed: Bool) {
        let was = voucher != nil
        if trusted, !asleep, epoch == self.epoch, network != nil, interface == wifi, home == self.home { voucher = app; until = now + Self.lease }
        else { voucher = nil }
        return (voucher != nil, was != (voucher != nil))
    }

    /// The app's connection closed. True when a trust was withdrawn.
    mutating func gone(_ app: UUID) -> Bool {
        guard voucher == app else { return false }
        voucher = nil
        return true
    }

    /// True when the lease ran out and a trust was withdrawn.
    mutating func expire(now: ContinuousClock.Instant = .now) -> Bool {
        guard voucher != nil, now >= until else { return false }
        voucher = nil
        return true
    }
}
