import CryptoKit
import Foundation
import Synchronization

/// Defence in depth for the tunnel extension: the engine runs as root, so it runs only the shape of config unbraid's
/// compiler writes, even if something in the app were turned against it. Every object, at every depth, may hold only the
/// fields the compiler writes for it (`Field`), so nothing it never writes can reach the engine: no services, rule sets,
/// listeners, relays or advertised routes, no interface outside the tunnel, no system proxy, no remote-control API or log
/// file. Only the protocol types the compiler uses (some engine types run programs or write files); the tun as the compiler
/// writes it and at most one authenticated proxy on loopback, on an unprivileged port; the compiler's own cache file and
/// Tailscale's state in its own folder, and no other file path anywhere; at most 4 MB; at most one Tailscale node. What the
/// compiler always writes must be there, and its fixed values as it writes them: one tun, a final route and resolvers, every
/// name pointing at something defined, and, with any endpoint, the rules that refuse what comes in through one. The engine reads field names without regard to case (Unicode folding included:
/// "ſ" reads as "s"), so names must be plain ASCII, every check ignores case, and an object holding two names that differ
/// only in case is refused. A Shadowsocks plugin can't name a file to read (cert=).
nonisolated enum ConfigVet {
    /// What a field may hold: a value (text, a number, true or false, or a list of those), an object or a list of objects
    /// with only these fields, or a list of objects checked on their own (`.list`).
    private enum Field { case value, object([String: Field]), objects([String: Field]), list }

    private static let sections: [String: Field] = [
        "log": .object(["level": .value, "timestamp": .value]),
        "dns": .object(["servers": .list, "rules": .list, "final": .value, "strategy": .value, "timeout": .value, "cache_capacity": .value,
                        "optimistic": .object(["enabled": .value, "timeout": .value])]),
        "inbounds": .list, "endpoints": .list, "outbounds": .list,
        "route": .object(["rules": .list, "final": .value, "auto_detect_interface": .value, "default_domain_resolver": .value]),
        "experimental": .object(["cache_file": .object(["enabled": .value, "path": .value, "store_fakeip": .value])]),
    ]

    private static func fields(_ names: String...) -> [String: Field] { Dictionary(uniqueKeysWithValues: names.map { ($0, .value) }) }

    private static let servers: [String: [String: Field]] = [
        "fakeip": fields("type", "tag", "inet4_range"),
        "local": fields("type", "tag"),
        "udp": fields("type", "tag", "server", "server_port", "detour"),
        "tcp": fields("type", "tag", "server", "server_port", "detour"),
        "https": fields("type", "tag", "server", "server_port", "path", "detour", "domain_resolver").merging(["tls": .object(fields("enabled", "server_name"))]) { $1 },
        "tls": fields("type", "tag", "server", "server_port", "detour", "domain_resolver").merging(["tls": .object(fields("enabled", "server_name"))]) { $1 },
        "openvpn": fields("type", "tag", "endpoint", "accept_default_resolvers", "fallback_server"),
        "tailscale": fields("type", "tag", "endpoint", "accept_default_resolvers"),
        "netbird": fields("type", "tag", "endpoint"),
    ]

    private static let inbounds: [String: [String: Field]] = [
        "tun": fields("type", "tag", "address", "mtu", "auto_route", "strict_route", "stack", "udp_mapping", "udp_timeout", "route_address",
                      "route_exclude_address"),
        "mixed": fields("type", "tag", "listen", "listen_port").merging(["users": .objects(fields("username", "password"))]) { $1 },
    ]

    private static let serverResolver: Field = .object(fields("server", "strategy"))

    private static let endpoints: [String: [String: Field]] = [
        "wireguard": fields("type", "tag", "mtu", "address", "private_key", "junk", "detour").merging([
            "domain_resolver": serverResolver,
            "peers": .objects(fields("address", "port", "public_key", "pre_shared_key", "allowed_ips", "persistent_keepalive_interval")),
        ]) { $1 },
        // Everything Manual's OpenVPN import writes.
        "openvpn-client": fields(
            "type", "tag", "server", "server_port", "network", "remote_random", "username", "password", "auth_retry", "data_ciphers",
            "data_ciphers_fallback", "auth", "compression_lzo", "compression", "allow_compression", "mss_fix_disabled", "mss_fix",
            "mss_fix_mode", "fragment", "mtu", "renegotiate_disabled", "renegotiate_interval", "renegotiate_bytes", "renegotiate_packets",
            "ping_interval", "ping_restart_disabled", "ping_restart", "tls_timeout", "handshake_window", "explicit_exit_notify",
            "block_ipv6", "replay_window", "replay_window_time", "route_no_pull"
        ).merging([
            "domain_resolver": serverResolver,
            "servers": .objects(fields("server", "server_port", "network")),
            "pull_filters": .objects(fields("action", "text")),
            "tls": .object(fields(
                "server_name", "server_name_type", "certificate", "client_certificate", "client_key", "peer_fingerprint",
                "remote_certificate_ku", "remote_certificate_tls", "remote_certificate_eku", "ns_certificate_type", "version_min",
                "version_max", "cipher", "certificate_profile"
            ).merging(["control_wrap": .object(fields("type", "key", "direction"))]) { $1 }),
        ]) { $1 },
        // No relay, SSH server or interface of its own; advertised routes and the exit node only as the
        // compiler writes it (see below).
        "netbird": fields("type", "tag", "management_url", "setup_key", "private_key", "hostname", "exit_node"),
        "tailscale": fields("type", "tag", "state_directory", "hostname", "accept_routes", "auth_key", "control_url", "exit_node", "inbound",
                            "exit_node_allow_lan_access", "taildrop_receive", "taildrop_min_free_bytes", "advertise_exit_node", "advertise_routes",
                            "listen_port"),
    ]

    private static let outbounds: [String: [String: Field]] = [
        "direct": fields("type", "tag"),
        // `network` is only ever the UDP hop of a disguised WireGuard tunnel (`ssHop`): an imported server never has one.
        "shadowsocks": fields("type", "tag", "server", "server_port", "method", "password", "plugin", "plugin_opts", "network")
            .merging(["domain_resolver": serverResolver]) { $1 },
        // A proxy server route: SOCKS version 5, its login when it has one. Never in a sealed copy (`sealable`).
        "socks": fields("type", "tag", "server", "server_port", "version", "username", "password"),
        // The V2Ray hop of a disguised WireGuard tunnel: VMess over TCP with an HTTP header, as the compiler writes it.
        "vmess": fields("type", "tag", "server", "server_port", "uuid", "security", "alter_id").merging([
            "transport": .object(fields("type", "method", "path", "host").merging([
                "headers": .object(fields("accept-encoding", "connection", "pragma", "user-agent")),
            ]) { $1 }),
        ]) { $1 },
    ]

    /// The largest configuration taken. `SiteMatch.max` websites make about 1 MB of rules, and 10 MB when every name is as
    /// long as a name can be (measured 2026-12-23): past this it can't be a setup's.
    static let maxSize = 16 << 20

    /// What a routing rule may match on, and in a logical rule each of its own rules (those may also be inverted).
    private static let routeMatch = fields("inbound", "auth_user", "process_path_regex", "ip_cidr", "domain", "domain_suffix", "port",
                                           "network", "protocol", "ip_version")
    /// What each routing action may say beyond its matches.
    private static let routeActions: [String: Set<String>] = ["route": ["outbound"], "reject": ["no_drop"], "hijack-dns": [], "resolve": ["server"]]
    private static let dnsMatch = fields("inbound", "process_path_regex", "domain", "domain_suffix", "query_type")
    private static let dnsActions: [String: Set<String>] = ["route": ["server", "rewrite_ttl"], "predefined": ["rcode"]]

    /// The tun as the compiler writes it: its addresses (the resolver the system is given is the next one), every address
    /// routed into it but local networks (`route_exclude_address` may only leave out those), gVisor's stack (the system
    /// stack listens on the tun's address), and a UDP session per destination.
    private static let tunAddress = ["172.19.0.1/30", "fdfe:dcba:9876::1/126"]
    /// Everything, and the tun's own subnet (where the resolver is) even inside an excluded local range.
    private static let tunRoutes: Set = ["0.0.0.0/0", "::/0", "172.19.0.0/30"]
    private static let localNetworks: Set = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4",
                                             "255.255.255.255/32", "fc00::/7", "fe80::/10", "ff00::/8"]
    /// The engine's lookup cache: the only file the compiler names, which the extension removes before each start
    /// (any other name would outlive the connection, or replace a file of the engine's own there).
    static let cacheFile = "cache.db"
    static let fakeRanges = (0..<8).map { "198.\(18 + $0 / 4).\($0 % 4 * 64).0/18" }
    static func nextFakeBlock(_ last: Int) -> Int { (last + 1) % fakeRanges.count }
    #if DEBUG
    /// Debug builds may log at debug level (DebugHooks.engineConfig).
    private static let logLevels: Set = ["warn", "debug"]
    #else
    private static let logLevels: Set = ["warn"]
    #endif

    /// Returns the config as checked, re-serialised: the engine runs exactly that, so names a parser would see twice
    /// (duplicates resolved differently by Foundation and Go) can't carry anything past the check.
    @discardableResult
    static func check(_ config: String) throws -> String {
        try check(config, tailnetDNSEnabled: tailnetDNSEnabled, hasTailnetDNSCopy: true)
    }

    // The extension sees the compiled JSON only. Check complete DNS rule groups there, and also require a matching
    // copy when the compiler supplies its input witness.
    static let tailnetDNSEnabled = true

    /// The caller supplies report presence from the same input that built the config.
    @discardableResult
    static func check(_ config: String, tailnetDNSEnabled: Bool, hasTailnetDNSCopy: Bool) throws -> String {
        let refused = Fail("The configuration was refused")
        guard config.utf8.count <= maxSize else { throw refused }
        // "Pause on trusted Wi-Fi": the branches may only take private addresses out of the tunnel, the rest is checked
        // without them, and they must be exactly the ones that rest gets. A Wi-Fi field anywhere else is refused.
        guard PauseOnWifi.goesByWifi(config) else {
            return try checkWhole(config, tailnetDNSEnabled: tailnetDNSEnabled, hasTailnetDNSCopy: hasTailnetDNSCopy)
        }
        guard let paused = PauseOnWifi.stripped(config), !PauseOnWifi.goesByWifi(paused.rest), pauseStaysHome(paused.whole) else { throw refused }
        let rest = try checkWhole(paused.rest, tailnetDNSEnabled: tailnetDNSEnabled, hasTailnetDNSCopy: hasTailnetDNSCopy)
        guard PauseOnWifi.wrap(rest, home: paused.home) == paused.whole else { throw refused }
        return paused.whole
    }

    /// Every check but the pause's own; never calls back into `check`.
    private static func checkWhole(_ config: String, tailnetDNSEnabled: Bool, hasTailnetDNSCopy: Bool) throws -> String {
        let allowsTailnetDNS = tailnetDNSEnabled && hasTailnetDNSCopy
        do { return try checkBase(config, allowProtectedLocalNames: true, allowsTailnetDNS: allowsTailnetDNS) }
        catch { return try checkLocalNames(config, production: true, allowsTailnetDNS: allowsTailnetDNS) }
    }

    /// The pause's limit, held here by itself (not by how the branches are made): what a vouched-for Wi-Fi sends direct
    /// names only a home network's addresses (never Tailscale's own range), and a resolver asked directly has one.
    private static func pauseStaysHome(_ config: String) -> Bool {
        let ranges: [(UInt32, Int)] = [(0x0A00_0000, 8), (0xAC10_0000, 12), (0xC0A8_0000, 16)]
        func private_(_ text: String) -> Bool {
            let parts = text.split(separator: "/", omittingEmptySubsequences: false)
            guard (1...2).contains(parts.count), ipv4(String(parts[0])), let length = parts.count == 2 ? Int(parts[1]) : 32,
                  (0...32).contains(length) else { return false }
            let a = parts[0].split(separator: ".").reduce(UInt32(0)) { $0 << 8 | UInt32($1)! }
            return ranges.contains { base, bits in length >= bits && (a ^ base) >> UInt32(32 - bits) == 0 }
        }
        guard let root = (try? JSONSerialization.jsonObject(with: Data(config.utf8))) as? [String: Any],
              let route = root["route"] as? [String: Any], let dns = root["dns"] as? [String: Any],
              let rules = route["rules"] as? [[String: Any]], let servers = dns["servers"] as? [[String: Any]] else { return false }
        /// How often a key stands anywhere in `value`.
        func count(_ keys: Set<String>, _ value: Any) -> Int {
            if let a = value as? [Any] { return a.reduce(0) { $0 + count(keys, $1) } }
            guard let o = value as? [String: Any] else { return 0 }
            return o.reduce(0) { $0 + (keys.contains($1.key.lowercased()) ? 1 : 0) + count(keys, $1.value) }
        }
        // A direct rule that goes by the Wi-Fi has exactly one address condition, private addresses only, as one of the
        // parts that must all hold: the engine dials only what that one covers.
        for rule in rules where rule["outbound"] as? String == "direct" && count(["wifi_ssid"], rule) > 0 {
            let parts = rule["rules"] as? [[String: Any]] ?? []
            guard rule["type"] as? String == "logical", rule["mode"] as? String == "and", rule["invert"] == nil,
                  count(["ip_cidr", "ip_is_private", "rule_set"], rule) == 1,
                  parts.contains(where: { part in
                      guard part["invert"] == nil, part["type"] == nil, count(["domain", "domain_suffix", "domain_keyword", "domain_regex"], part) == 0,
                            let list = part["ip_cidr"] as? [String], !list.isEmpty else { return false }
                      return list.allSatisfy(private_)
                  }) else { return false }
        }
        let tunnelled = Set(servers.filter { $0["detour"] as? String == "home-wg" }.compactMap { $0["tag"] as? String })
        return servers.allSatisfy { server in
            guard let tag = server["tag"] as? String, tag.hasSuffix("-lan"), tunnelled.contains(String(tag.dropLast(4))) else { return true }
            if let resolver = server["domain_resolver"] as? String {
                // The exact filter twin is also checked when the branches are rebuilt.
                return server["detour"] as? String == "home-wg" && resolver.hasSuffix("-lan")
            }
            return server["detour"] == nil && private_(server["server"] as? String ?? "")
        }
    }

    @discardableResult
    private static func checkBase(_ config: String, allowProtectedLocalNames: Bool = false,
                                  allowsTailnetDNS: Bool = false, localNameBoot: [[String: Any]] = []) throws -> String {
        let refused = Fail("The configuration was refused")
        guard config.utf8.count <= ConfigVet.maxSize, let parsed = try? JSONSerialization.jsonObject(with: Data(config.utf8)),
              walk(parsed, cachePathAllowed: false), let root = parsed as? [String: Any], let r = folded(root),
              fits(r, sections), ["dns", "inbounds", "outbounds", "route"].allSatisfy({ r[$0] != nil }) else { throw refused }
        func object(_ v: Any?) throws -> [String: Any] {
            guard let v else { return [:] }
            guard let o = v as? [String: Any], let f = folded(o) else { throw refused }
            return f
        }
        // A section of the wrong shape is refused, not skipped.
        func objects(_ v: Any?) throws -> [[String: Any]] {
            guard let v else { return [] }
            guard let a = v as? [Any] else { throw refused }
            return try a.map { try object($0) }
        }
        func type(_ o: [String: Any]) -> String { (o["type"] as? String)?.lowercased() ?? "" }
        /// Each item a known type holding only that type's fields.
        func typed(_ items: [[String: Any]], _ known: [String: [String: Field]]) throws {
            guard items.allSatisfy({ item in known[type(item)].map { fits(item, $0) } ?? false }) else { throw refused }
        }

        let dns = try object(r["dns"]), route = try object(r["route"])
        let servers = try objects(dns["servers"]), inbounds = try objects(r["inbounds"])
        let endpoints = try objects(r["endpoints"]), outbounds = try objects(r["outbounds"]), exits = endpoints + outbounds
        let refusalTag = "dns-filter-refused"
        let refusals = servers.filter { type($0) == "hosts" }
        let refusedHost: String?
        if let refusal = refusals.first {
            guard refusals.count == 1, Set(refusal.keys) == ["type", "tag", "predefined"],
                  refusal["tag"] as? String == refusalTag, let entries = refusal["predefined"] as? [String: [Any]],
                  entries.count == 1, let entry = entries.first, plainName(entry.key), entry.value.isEmpty else { throw refused }
            refusedHost = entry.key
        } else { refusedHost = nil }
        try typed(servers.filter { type($0) != "hosts" }, Self.servers)
        guard servers.allSatisfy({ server in
            guard let value = server["fallback_server"] else { return true }
            guard type(server) == "openvpn", let ip = value as? String else { return false }
            return ipv4(ip)
        }) else { throw refused }
        try typed(inbounds, Self.inbounds)
        try typed(endpoints, Self.endpoints)
        try typed(outbounds, Self.outbounds)

        let tuns = inbounds.filter { type($0) == "tun" }, proxies = inbounds.filter { type($0) == "mixed" }
        guard tuns.count == 1, let tun = tuns.first, tunAddressFits(tun, endpoints), isFlag(tun["auto_route"]), tun["auto_route"] as? Bool == true,
              tun["stack"] as? String == "gvisor", tun["udp_mapping"] as? String == "address_and_port_dependent",
              let routed = tun["route_address"] as? [String], Set(routed).isSuperset(of: tunRoutes),
              Set(tun["route_exclude_address"] as? [String] ?? []).isSubset(of: localNetworks),
              tun["route_exclude_address"] == nil || tun["route_exclude_address"] is [String] else { throw refused }
        // What the compiler writes the same every time: the fake addresses' range, the log level, IPv4 lookups only, and
        // Direct leaving through the network's own interface with names resolved locally.
        let log = try object(r["log"])
        guard logLevels.contains(log["level"] as? String ?? ""), dns["strategy"] as? String == "ipv4_only",
              isFlag(route["auto_detect_interface"]), route["auto_detect_interface"] as? Bool == true,
              route["default_domain_resolver"] as? String == "local",
              servers.allSatisfy({ type($0) != "fakeip" || (["198.18.0.0/15"] + fakeRanges).contains($0["inet4_range"] as? String ?? "") }) else { throw refused }
        // Junk packets before a WireGuard handshake: a count the engine takes (0 to 16), never anything else.
        guard endpoints.allSatisfy({ e in
            guard let j = e.first(where: { $0.key.lowercased() == "junk" })?.value else { return true }
            return !isFlag(j) && (j as? Int).map { (0...16).contains($0) } == true
        }) else { throw refused }
        // A WireGuard endpoint's `detour` is a V2Ray hop (each hop for one endpoint, every hop used) or another WireGuard
        // endpoint (Via: its tunnel runs inside that one). V2Ray is never an exit a rule, resolver or the final route can
        // name. A hop is as the compiler writes it: a plain IPv4 server, VMess without encryption over TCP with the HTTP
        // header, nothing else.
        // Mullvad's Shadowsocks hop is the same kind of detour: UDP only, named for the one WireGuard endpoint that owns it,
        // and that endpoint's peer is this Mac's own loopback (the engine carries its packets through the hop).
        let ssHops = outbounds.filter(isSsHop)
        // Only named servers reached directly through the Mac's own resolver can opt into IPv6.
        for exit in exits {
            guard let value = exit["domain_resolver"] else { continue }
            let resolver = try object(value)
            guard resolver["server"] as? String == "local", resolver["strategy"] as? String == "prefer_ipv4",
                  servers.contains(where: { type($0) == "local" && $0["tag"] as? String == "local" }),
                  exit["detour"] == nil, !isSsHop(exit) else { throw refused }
            if type(exit) == "wireguard" {
                guard try objects(exit["peers"]).contains(where: { serverByName($0["address"]) }) else { throw refused }
            } else {
                let remotes = exit["servers"] == nil ? [exit] : try objects(exit["servers"])
                guard remotes.contains(where: {
                    $0["network"] as? String != "udp4" && $0["network"] as? String != "tcp4" && serverByName($0["server"])
                }) else { throw refused }
            }
        }
        let hops = outbounds.filter { type($0) == "vmess" } + ssHops
        // An imported server behind a plugin always says TCP only: a copy sealed by an older version without it is refused.
        guard outbounds.allSatisfy({ type($0) != "shadowsocks" || isSsHop($0) || ($0["plugin"] == nil ? $0["network"] == nil : tcpOnly($0)) }),
              hops.allSatisfy({ type($0) == "vmess" ? vmessHop($0) : ssHop($0) }), let hopTags = tags(hops) else { throw refused }
        let detours = endpoints.compactMap { $0["detour"] }
        guard detours.allSatisfy({ $0 is String }), endpoints.allSatisfy({ $0["detour"] == nil || type($0) == "wireguard" }),
              let endpointTags = tags(endpoints) else { throw refused }
        let wgTags = Set(endpoints.filter { type($0) == "wireguard" }.compactMap { $0["tag"] as? String })
        let viaDetours = detours.compactMap { $0 as? String }.filter { !hopTags.contains($0) }
        let hopDetours = detours.compactMap { $0 as? String }.filter { hopTags.contains($0) }
        guard hopDetours.count == hops.count, Set(hopDetours) == hopTags,
              // Each Shadowsocks hop is used by the endpoint it is named for, whose peers all dial loopback on a real port.
              ssHops.allSatisfy({ hop in
                  guard let tag = hop["tag"] as? String,
                        let owner = endpoints.first(where: { $0["detour"] as? String == tag }), type(owner) == "wireguard",
                        owner["tag"] as? String == String(tag.dropFirst(3)),
                        let peers = owner["peers"] as? [Any], !peers.isEmpty else { return false }
                  return peers.allSatisfy { p in
                      guard let p = (p as? [String: Any]).flatMap(folded), p["address"] as? String == "127.0.0.1",
                            !isFlag(p["port"]), let port = p["port"] as? Int else { return false }
                      return (1...65535).contains(port)
                  }
              }),
              // Through another WireGuard endpoint: one that exists, is not the endpoint itself, and goes straight out (no
              // detour of its own), so a tunnel is inside one other tunnel at most and no loop can form.
              endpoints.allSatisfy({ e in
                  guard let d = e["detour"] as? String, viaDetours.contains(d) else { return true }
                  guard d != e["tag"] as? String, wgTags.contains(d), let target = endpoints.first(where: { $0["tag"] as? String == d }) else { return false }
                  return target["detour"] == nil
              }),
              endpointTags.isSuperset(of: Set(viaDetours)),
              // Behind a hop or another tunnel, every peer is a plain address: a name would be looked up on the network's
              // own resolver before anything goes through it.
              endpoints.allSatisfy({ e in
                  e["detour"] == nil || ((e["peers"] as? [Any])?.allSatisfy { p in ((p as? [String: Any]).flatMap(folded)?["address"] as? String).map(ipv4) == true } ?? false)
              }) else { throw refused }
        // The app's own way into each exit: loopback only, on a port of the app's choosing (never a privileged one root
        // alone could take), and never without a password.
        guard proxies.count <= 1, proxies.allSatisfy({ p in
            let port = p["listen_port"] == nil ? 0 : isFlag(p["listen_port"]) ? nil : p["listen_port"] as? Int
            guard p["listen"] as? String == "127.0.0.1", let port, port == 0 || (1024...65_535).contains(port),
                  let users = p["users"] as? [Any], !users.isEmpty else { return false }
            return users.allSatisfy { u in
                guard let u = (u as? [String: Any]).flatMap(folded) else { return false }
                return !(u["username"] as? String ?? "").isEmpty && !(u["password"] as? String ?? "").isEmpty
            }
        }) else { throw refused }
        for item in exits {
            // Files are taken only with the compiler's own two values together. The folder they land in is the
            // extension's to name (`owned`), never the app's.
            if item["taildrop_receive"] != nil || item["taildrop_min_free_bytes"] != nil {
                guard type(item) == "tailscale", isFlag(item["taildrop_receive"]), item["taildrop_receive"] as? Bool == true,
                      !isFlag(item["taildrop_min_free_bytes"]), item["taildrop_min_free_bytes"] as? Int == Int(Taildrop.floor) else { throw refused }
            }
            if let routes = item["advertise_routes"] {
                guard type(item) == "tailscale", let ranges = routes as? [String], LocalNetworks.validList(ranges) else { throw refused }
            }
            // This Mac is offered as an exit node only as the compiler writes it: a flag with the value true, and never
            // while the endpoint uses an exit node of its own.
            if let offer = item["advertise_exit_node"] {
                guard type(item) == "tailscale", isFlag(offer), offer as? Bool == true, item["exit_node"] == nil else { throw refused }
            }
            // Tailscale writes its state as root: only into its own folder. Its control server only over HTTPS: over
            // plain HTTP a network attacker could hand it a fake control-server key.
            if type(item) == "netbird" {
                guard item["tag"] as? String == "home-nb", let address = item["management_url"] as? String,
                      let url = URLComponents(string: address), url.scheme == "https", url.host?.isEmpty == false,
                      url.user == nil, url.password == nil, url.path.isEmpty || url.path == "/",
                      url.query == nil, url.fragment == nil,
                      let key = item["private_key"] as? String, Data(base64Encoded: key)?.count == 32,
                      let hostname = item["hostname"] as? String, !hostname.isEmpty,
                      ["setup_key", "exit_node"].allSatisfy({ item[$0] == nil || (item[$0] as? String)?.isEmpty == false })
                else { throw refused }
            }
            if type(item) == "tailscale", tailscaleID(item["state_directory"] as? String) == nil { throw refused }
            // Its own port, from the range nothing else is given: as the compiler writes it.
            if let port = item["listen_port"] {
                guard type(item) == "tailscale", !isFlag(port), let n = port as? Int, (49_152...65_535).contains(n) else { throw refused }
            }
            if let url = item["control_url"] {
                guard let c = URLComponents(string: url as? String ?? ""), c.scheme == "https", !(c.host ?? "").isEmpty, c.user == nil,
                      c.password == nil else { throw refused }
            }
            if type(item) == "shadowsocks" { try checkPlugin(item) }
            // SOCKS version 5 to a server and port, as the compiler writes it: never 4 or 4a, which take no password.
            if type(item) == "socks", item["version"] as? String != "5" || !(item["server"] is String) || !(item["server_port"] is Int) { throw refused }
        }
        // What the compiler always writes, so nothing is left to the engine's defaults: a final route and resolvers, every
        // name pointing at something that exists.
        // At most one Tailscale endpoint: one engine has one state store, and two nodes would take
        // turns overwriting it.
        let netbirdServers = servers.filter { type($0) == "netbird" }
        guard netbirdServers.count <= 1, netbirdServers.allSatisfy({
                  $0["tag"] as? String == "dns-netbird" && $0["endpoint"] as? String == "home-nb"
              }),
              exits.count(where: { type($0) == "netbird" }) <= 1,
              exits.count(where: { type($0) == "tailscale" }) <= 1,
              let exitTags = tags(exits), let serverTags = tags(servers), !serverTags.isEmpty,
              let bootTags = tags(servers + localNameBoot),
              let final = route["final"] as? String, exitTags.contains(final), !hopTags.contains(final),
              servers.allSatisfy({ s in s["detour"] == nil || exitTags.contains(s["detour"] as? String ?? "") && !hopTags.contains(s["detour"] as? String ?? "") }),
              servers.allSatisfy({ s in s["domain_resolver"] == nil || (bootTags.contains(s["domain_resolver"] as? String ?? "") && s["domain_resolver"] as? String != s["tag"] as? String) }),
              // A tunnel's own resolver asks through an endpoint of its kind.
              servers.allSatisfy({ s in
                  s["endpoint"] == nil || endpoints.contains { $0["tag"] as? String == s["endpoint"] as? String && type($0) == (type(s) == "openvpn" ? "openvpn-client" : type(s)) }
              }),
              serverTags.subtracting([refusalTag]).contains(dns["final"] as? String ?? ""),
              serverTags.subtracting([refusalTag]).contains(route["default_domain_resolver"] as? String ?? ""),
              namesOnly(serverTags.subtracting([refusalTag]), in: dns["rules"]),
              namesOnly(serverTags.subtracting([refusalTag]), in: route["rules"]) else { throw refused }
        // Plain lookups over TCP only through a tunnel that carries nothing else.
        guard servers.allSatisfy({ s in type(s) != "tcp" || outbounds.contains { tcpOnly($0) && $0["tag"] as? String == s["detour"] as? String } }) else { throw refused }
        for server in servers where ["https", "tls"].contains(type(server)) {
            guard let address = server["server"] as? String, !address.isEmpty,
                  let port = server["server_port"] as? Int, !isFlag(server["server_port"]), (1...65535).contains(port),
                  let tls = (server["tls"] as? [String: Any]).flatMap(folded), isFlag(tls["enabled"]), tls["enabled"] as? Bool == true,
                  tls["server_name"] == nil || (tls["server_name"] as? String)?.isEmpty == false,
                  type(server) != "https" || ((server["path"] as? String)?.hasPrefix("/") == true) else { throw refused }
            guard ipv4(address) || server["domain_resolver"] is String else { throw refused }
            if let resolver = server["domain_resolver"] as? String {
                if resolver == refusalTag {
                    guard address == refusedHost else { throw refused }
                    continue
                }
                // A tunnel's own resolver (an OpenVPN server's, the tailnet's) names a server reached through that tunnel.
                guard let boot = (servers + localNameBoot).first(where: { $0["tag"] as? String == resolver }),
                      ["udp", "tcp", "openvpn", "tailscale", "netbird", "local"].contains(type(boot)) else { throw refused }
                // A network's rule asked through the default route looks the name up there; the filter stays on its own route.
                if localNameBoot.contains(where: { $0["tag"] as? String == resolver }), boot["detour"] as? String == final,
                   previewOutsideResolver(boot["server"] as? String ?? "") { continue }
                if let detour = server["detour"] as? String {
                    if (localNameBoot.contains { $0["tag"] as? String == resolver } || ["dns-tailnet", "dns-netbird"].contains(resolver)),
                       outbounds.contains(where: { $0["tag"] as? String == detour && type($0) == "socks" }) { continue }
                    guard boot["detour"] as? String == detour || ["openvpn", "tailscale", "netbird"].contains(type(boot)) && boot["endpoint"] as? String == detour else { throw refused }
                } else if type(boot) != "local" { throw refused }
            }
        }
        let routeRules = try objects(route["rules"]), dnsRules = try objects(dns["rules"])
        guard routeRules.allSatisfy({ routeRule($0, exits: exitTags.subtracting(hopTags)) }), dnsRules.allSatisfy({
                  dnsRule($0) || !netbirdServers.isEmpty && netbirdResponseRule($0)
              }) else { throw refused }
        let fake = servers.filter { type($0) == "fakeip" }
        guard fake.count == 1, let range = fake[0]["inet4_range"] as? String else { throw refused }
        let noDrop = routeRules.filter { $0["no_drop"] != nil }
        let dnsGuards = allowProtectedLocalNames ? routeRules.indices.filter { manualTCPGuard(routeRules[$0], production: true) } : []
        // A protective build adds only named refusals and the TCP guard. Placed rules are checked as whole groups.
        if let position = dnsGuards.first {
            guard dnsGuards.count == 1, endpoints.isEmpty, routeRules.indices.contains(position + 1),
                  protectedLocalNames(dns: dnsRules, route: routeRules, allowsTailnetDNS: allowsTailnetDNS),
                  Set(routeRules[position + 1].keys) == ["protocol", "action"],
                  routeRules[position + 1]["protocol"] as? String == "dns",
                  routeRules[position + 1]["action"] as? String == "hijack-dns" else { throw refused }
        }
        guard noDrop.allSatisfy({ rule in
            if !dnsGuards.isEmpty, manualTCPGuard(rule, production: true) || protectedRouteScope(rule) != nil { return true }
            let keys = Set(rule.keys)
            return rule["action"] as? String == "reject" && isFlag(rule["no_drop"]) && rule["no_drop"] as? Bool == true
                && (keys == ["action", "no_drop"] || keys == ["process_path_regex", "action", "no_drop"] || keys == ["ip_cidr", "action", "no_drop"]
                    || keys == ["domain", "domain_suffix", "action", "no_drop"]
                    || keys == ["domain", "domain_suffix", "network", "action", "no_drop"] && rule["network"] as? String == "udp")
        }) else { throw refused }
        let unspecified = Set(["0.0.0.0/32", "::/128"])
        let guards = routeRules.indices.filter { index in
            let rule = routeRules[index]
            guard rule["no_drop"] != nil, rule["ip_cidr"] != nil, !dnsGuards.contains(index) else { return false }
            guard let ranges = rule["ip_cidr"] as? [String] else { return true }
            return ranges.count != 2 || Set(ranges) != unspecified
        }
        if range == "198.18.0.0/15" {
            guard guards.isEmpty else { throw refused }
        } else {
            let expected = Set(fakeRanges.filter { $0 != range })
            guard guards.count == 1, let position = guards.first, position == (endpoints.isEmpty ? 0 : 1) else { throw refused }
            let rule = routeRules[position]
            guard Set(rule.keys) == ["ip_cidr", "action", "no_drop"], rule["action"] as? String == "reject",
                  isFlag(rule["no_drop"]), rule["no_drop"] as? Bool == true,
                  let ranges = rule["ip_cidr"] as? [String], ranges.count == 7, Set(ranges) == expected else { throw refused }
        }
        // Whatever a tunnel's far side sends into it is refused before any other rule, connections and lookups alike. A
        // copy sealed by an older version without these rules is refused too, until the app seals a current one.
        if let tunnels = tags(endpoints), !tunnels.isEmpty {
            func refusesTunnels(_ rule: [String: Any]?, _ fields: [String: String]) -> Bool {
                guard let rule, Set(rule.keys) == Set(fields.keys).union(["inbound"]), let inbound = rule["inbound"] as? [String],
                      Set(inbound) == tunnels else { return false }
                return fields.allSatisfy { rule[$0.key] as? String == $0.value }
            }
            guard refusesTunnels(routeRules.first, ["action": "reject"]),
                  refusesTunnels(dnsRules.first, ["action": "predefined", "rcode": "REFUSED"]) else { throw refused }
        }
        let cache = try object(try object(r["experimental"])["cache_file"])
        // The stand-in addresses are kept in the cache file: without it a reload would start the same block with an empty
        // table while programs hold its addresses.
        guard cache["path"] == nil || cache["path"] as? String == cacheFile,
              isFlag(cache["enabled"]), cache["enabled"] as? Bool == true,
              isFlag(cache["store_fakeip"]), cache["store_fakeip"] as? Bool == true,
              let data = try? JSONSerialization.data(withJSONObject: parsed, options: [.withoutEscapingSlashes, .sortedKeys]),
              let canonical = String(data: data, encoding: .utf8) else { throw refused }
        return canonical
    }

    /// Select the table's block after checking the original policy, then check the exact config that will run.
    static func fakeBlock(_ checked: String, _ block: Int) throws -> String {
        let refused = Fail("The configuration was refused")
        guard fakeRanges.indices.contains(block),
              var root = try JSONSerialization.jsonObject(with: Data(checked.utf8)) as? [String: Any],
              let dnsKey = root.keys.first(where: { $0.lowercased() == "dns" }),
              let routeKey = root.keys.first(where: { $0.lowercased() == "route" }),
              var dns = root[dnsKey] as? [String: Any], var route = root[routeKey] as? [String: Any],
              let serversKey = dns.keys.first(where: { $0.lowercased() == "servers" }),
              let rulesKey = route.keys.first(where: { $0.lowercased() == "rules" }),
              var servers = dns[serversKey] as? [[String: Any]], var rules = route[rulesKey] as? [[String: Any]],
              let index = servers.firstIndex(where: { ($0.first { $0.key.lowercased() == "type" }?.value as? String)?.lowercased() == "fakeip" }),
              let rangeKey = servers[index].keys.first(where: { $0.lowercased() == "inet4_range" }) else { throw refused }
        servers[index][rangeKey] = fakeRanges[block]
        rules.removeAll { rule in
            guard let rule = folded(rule), Set(rule.keys) == ["ip_cidr", "action", "no_drop"],
                  let ranges = rule["ip_cidr"] as? [String] else { return false }
            return ranges.count == 7 && Set(ranges).count == 7 && Set(ranges).isSubset(of: Set(fakeRanges))
        }
        // Only a tunnel peer's ingress refusal precedes the stale-address guard. Without endpoints, the
        // first rule may instead be the TCP DNS refusal for protected local names.
        let endpoints = root.first { $0.key.lowercased() == "endpoints" }?.value as? [[String: Any]]
        let insertion = endpoints?.isEmpty == false ? 1 : 0
        rules.insert(["ip_cidr": fakeRanges.enumerated().filter { $0.offset != block }.map(\.element),
                      "action": "reject", "no_drop": true], at: insertion)
        dns[serversKey] = servers; route[rulesKey] = rules
        root[dnsKey] = dns; root[routeKey] = route
        let data = try JSONSerialization.data(withJSONObject: root, options: [.withoutEscapingSlashes, .sortedKeys])
        return try check(String(decoding: data, as: UTF8.self))
    }

    /// What a stale copy's fallback may refuse by (`isFallback(_:blocks:)`).
    private static let blockNames: Set = ["process_path_regex", "process_path", "process_name", "domain", "domain_suffix", "domain_keyword", "domain_regex"]

    /// Fields that can carry a secret or name a server, at any depth: none may appear in a credential-free configuration.
    /// (A rule's "server" names a resolver by its tag.)
    private static let secretFields: Set = ["auth_key", "private_key", "pre_shared_key", "password", "username", "users", "key",
                                            "client_key", "client_certificate", "certificate", "control_url", "state_directory",
                                            "server_port", "servers", "peers", "endpoint", "detour"]

    /// Whether [checked] (as `check` returns it) is a Connect on Demand fallback (`PacketTunnelProvider.sealFallback`): it
    /// can use no account and reaches no server (no endpoint, no outbound but direct, no inbound but the tun, only the
    /// local and fake resolvers, none of `secretFields` anywhere, DNS servers aside, which are listed under "servers"), and
    /// it lets traffic out as Direct does: everything leaves through direct (routing's final) and nothing is refused but
    /// IPv6, stale fake addresses, and paired DNS and TUN refusals for saved local-name suffixes. Only address lookups
    /// go to the fake resolver, which answers nothing else.
    /// [blocks]: a stale copy's fallback (`Compiler.staleFallback`) may also refuse what a rule names (blocked apps and
    /// websites), never everything: each refusal matches something, and what no rule claims still leaves through direct.
    /// [allowsTailnetDNS]: allows report-specific DNS refusals in a checked blocking fallback.
    static func isFallback(_ checked: String, blocks: Bool = false, allowsTailnetDNS: Bool = tailnetDNSEnabled) -> Bool {
        guard let parsed = try? JSONSerialization.jsonObject(with: Data(checked.utf8)), let root = (parsed as? [String: Any]).flatMap(folded) else { return false }
        /// Each item of a list section, names case-folded; nil when the section isn't a list of objects.
        func items(_ v: Any?) -> [[String: Any]]? {
            guard let v else { return [] }
            guard let list = v as? [Any] else { return nil }
            let objects = list.compactMap { ($0 as? [String: Any]).flatMap(folded) }
            return objects.count == list.count ? objects : nil
        }
        func types(_ list: [[String: Any]]) -> Set<String> { Set(list.map { ($0["type"] as? String)?.lowercased() ?? "" }) }
        guard let dns = (root["dns"] as? [String: Any]).flatMap(folded), let servers = items(dns["servers"]), let dnsRules = items(dns["rules"]),
              let route = (root["route"] as? [String: Any]).flatMap(folded), let routeRules = items(route["rules"]),
              let endpoints = items(root["endpoints"]), let outbounds = items(root["outbounds"]), let inbounds = items(root["inbounds"]),
              endpoints.isEmpty, types(outbounds).isSubset(of: ["direct"]), types(inbounds) == ["tun"],
              types(servers).isSubset(of: ["local", "fakeip"]) else { return false }
        // Resolvers by tag: lookups are answered by the local one, and only address lookups by the fake one, as the
        // compiler writes them (it answers nothing else, so every other lookup sent there would fail); whatever no rule
        // claims, by the local one.
        var resolvers: [String: String] = [:]
        for server in servers {
            guard let tag = server["tag"] as? String, resolvers[tag] == nil else { return false }
            resolvers[tag] = (server["type"] as? String)?.lowercased()
        }
        // A rule that names what it applies to: never one that refuses everything.
        func matches(_ r: [String: Any]) -> Bool {
            if r["type"] != nil {
                // Every one of its rules applies ("and"), and one names something; never "or", whose rules may cover
                // everything between them (a program and its inverse).
                let own = (r["rules"] as? [Any] ?? []).map { ($0 as? [String: Any]).flatMap(folded).map(names) ?? false }
                return (r["mode"] as? String)?.lowercased() == "and" && own.contains(true)
            }
            return names(r) || Set(r.keys) == ["network", "action"] && (r["network"] as? String)?.lowercased() == "icmp"
        }
        // A program or a name: what a block applies to, never an address range, a protocol or a port alone.
        func names(_ r: [String: Any]) -> Bool { !Set(r.keys).isDisjoint(with: Self.blockNames) }
        // HTTPS and SVCB lookups answered empty (a blocking setup's), never refused: no lookup of a name fails for it.
        func svcb(_ r: [String: Any]) -> Bool {
            Set(r.keys) == ["query_type", "action", "rcode"] && (r["rcode"] as? String)?.uppercased() == "NOERROR"
                && Set((r["query_type"] as? [Any] ?? []).compactMap { ($0 as? String)?.uppercased() }) == ["HTTPS", "SVCB"]
        }
        // A logical DNS rule may hand lookups to a resolver: only refusals are taken here.
        func routes(_ r: [String: Any]) -> Bool { r["server"] != nil }
        func addresses(_ v: Any?) -> Bool {
            guard let v else { return false }
            let list = v as? [Any] ?? [v]
            return !list.isEmpty && list.allSatisfy { ["A", "AAAA"].contains($0 as? String ?? "") }
        }
        func dnsHijack(_ rule: [String: Any]) -> Bool {
            guard (rule["action"] as? String)?.lowercased() == "hijack-dns" else { return false }
            return Set(rule.keys) == ["protocol", "action"] && (rule["protocol"] as? String)?.lowercased() == "dns"
                || Set(rule.keys) == ["port", "network", "action"] && rule["port"] as? Int == 53 && (rule["network"] as? String)?.lowercased() == "udp"
        }
        func staleAddressGuard(_ rule: [String: Any]) -> Bool {
            Set(rule.keys) == ["ip_cidr", "action", "no_drop"]
                && (rule["action"] as? String)?.lowercased() == "reject" && trueFlag(rule["no_drop"])
                && Set(rule["ip_cidr"] as? [String] ?? []).count == 7
                && Set(rule["ip_cidr"] as? [String] ?? []).isSubset(of: Set(fakeRanges))
        }
        // The emergency fallback has only one DNS refusal and its matching TUN refusal. They must come before any
        // lookup or Direct decision. The stale-fake-address guard precedes the TCP guard and the DNS hijacks.
        let emergencyNames = !blocks && routeRules.indices.contains(4) && staleAddressGuard(routeRules[0])
            && manualTCPGuard(routeRules[1], production: true)
            && dnsHijack(routeRules[2]) && routeRules[2]["protocol"] != nil
            && dnsHijack(routeRules[3]) && routeRules[3]["port"] != nil
            && protectedRouteScope(routeRules[4]) != nil
            && dnsRules.first.flatMap(protectedDNSScope) != nil
            && protectedLocalNames(dns: dnsRules, route: routeRules, allowsTailnetDNS: false)
        // Domains are resolved with the local resolver too, by default, when routing connects to them.
        guard resolvers[dns["final"] as? String ?? ""] == "local", resolvers[route["default_domain_resolver"] as? String ?? ""] == "local",
              dnsRules.enumerated().allSatisfy({ index, r in
                  if emergencyNames, index == 0 { return true }
                  if blocks, ["reject", "predefined"].contains((r["action"] as? String)?.lowercased() ?? "") || r["type"] != nil {
                      return (matches(r) || svcb(r)) && dnsRule(r) && !routes(r)
                  }
                  guard (r["action"] as? String)?.lowercased() ?? "route" == "route" else { return false }
                  switch resolvers[r["server"] as? String ?? ""] {
                  case "local": return true
                  case "fakeip": return addresses(r["query_type"])
                  default: return false
                  }
              }) else { return false }
        // Out through direct, whatever no rule claims; IPv6, stale fake addresses and unspecified addresses are refused.
        let direct = Set(outbounds.compactMap { $0["tag"] as? String })
        let protectsLocalNames = blocks && protectedLocalNames(dns: dnsRules, route: routeRules, allowsTailnetDNS: allowsTailnetDNS)
        guard let final = route["final"] as? String, direct.contains(final),
              routeRules.enumerated().allSatisfy({ index, r in
                  if emergencyNames, index == 1 || index == 4 { return true }
                  if protectsLocalNames, manualTCPGuard(r, production: true) { return true }
                  if blocks, (r["action"] as? String)?.lowercased() == "reject", matches(r), routeRule(r, exits: direct) { return true }
                  switch (r["action"] as? String)?.lowercased() ?? "route" {
                  case "route": return r["type"] == nil && direct.contains(r["outbound"] as? String ?? "")
                  case "reject": return Set(r.keys) == ["ip_version", "action"] && (r["ip_version"] as? Int) == 6
                          || staleAddressGuard(r)
                          || Set(r.keys) == ["ip_cidr", "action", "no_drop"] && r["no_drop"] as? Bool == true
                              && (r["ip_cidr"] as? [String])?.count == 2
                              && Set(r["ip_cidr"] as? [String] ?? []) == ["0.0.0.0/32", "::/128"]
                  // Only DNS is taken for the engine's resolver, as the compiler writes it.
                  case "hijack-dns": return dnsHijack(r)
                  // With the local resolver: the fake one would send everything to addresses that lead nowhere.
                  case "resolve": return r["type"] == nil && resolvers[r["server"] as? String ?? ""] == "local"
                  default: return false
                  }
              }) else { return false }
        func clean(_ v: Any, _ name: String?) -> Bool {
            if let a = v as? [Any] { return a.allSatisfy { clean($0, nil) } }
            guard let o = v as? [String: Any] else { return true }
            return o.allSatisfy { k, value in
                let key = k.lowercased()
                // The resolvers were checked above: only the local and fake ones.
                if key == "servers", name == "dns" { return true }
                return !secretFields.contains(key) && clean(value, key)
            }
        }
        return clean(root, nil)
    }

    /// A routing rule: its matches, then one of the actions the compiler uses with only what that action takes. A logical
    /// rule's own rules only match, one level deep.
    private static func routeRule(_ rule: [String: Any], exits: Set<String>) -> Bool {
        var match = routeMatch
        if let t = rule["type"] {
            guard t as? String == "logical", ["and", "or"].contains(rule["mode"] as? String ?? ""), let own = rule["rules"] as? [Any], !own.isEmpty,
                  own.allSatisfy({ fits($0, .object(routeMatch.merging(["invert": .value]) { $1 })) })
            else { return false }
            match = ["type": .value, "mode": .value, "rules": .list]
        }
        let action = rule["action"] as? String ?? "route"
        guard rule["action"] == nil || rule["action"] is String, let extra = routeActions[action],
              fits(rule, match.merging(fields("action")) { $1 }.merging(extra.map { ($0, Field.value) }) { $1 }) else { return false }
        switch action {
        case "route": return exits.contains(rule["outbound"] as? String ?? "")
        case "resolve": return rule["server"] != nil
        default: return true
        }
    }

    /// A DNS rule: its matches, then a resolver (with how long its answers are kept) or a fixed refusal.
    private static func dnsRule(_ rule: [String: Any]) -> Bool {
        // A logical rule (a website's lookups but those of a name under it with a rule of its own): matches only in its
        // own rules, each one of the matches below (or its inverse).
        var match = dnsMatch
        if let t = rule["type"] {
            guard t as? String == "logical", rule["mode"] as? String == "and", let own = rule["rules"] as? [Any], !own.isEmpty,
                  own.allSatisfy({ fits($0, .object(dnsMatch.merging(["invert": .value]) { $1 })) })
            else { return false }
            match = ["type": .value, "mode": .value, "rules": .list]
        }
        let action = rule["action"] as? String ?? "route"
        guard rule["action"] == nil || rule["action"] is String, let extra = dnsActions[action],
              fits(rule, match.merging(fields("action")) { $1 }.merging(extra.map { ($0, Field.value) }) { $1 }) else { return false }
        return action == "route" ? rule["server"] != nil : ["REFUSED", "NXDOMAIN", "NOERROR"].contains(rule["rcode"] as? String ?? "")
    }

    /// The flat name predicates used by the mesh DNS and TUN rules.
    private static func meshNameMatch(_ match: [String: Any], inverted: Bool = false) -> Bool {
        let name = match["domain_suffix"] ?? match["domain"]
        let keys = Set(match.keys)
        let siteKeys: Set<String> = inverted ? ["domain", "domain_suffix", "invert"] : ["domain", "domain_suffix"]
        if keys == siteKeys, !inverted || trueFlag(match["invert"]),
           let domains = match["domain"] as? [String], !domains.isEmpty, domains.allSatisfy(plainName) {
            return match["domain_suffix"] as? [String] == domains.map { "." + $0 }
        }
        let validKeys: [Set<String>] = inverted ? [["domain_suffix", "invert"], ["domain", "invert"]]
            : [["domain_suffix"], ["domain"]]
        guard validKeys.contains(keys), (!inverted || trueFlag(match["invert"])), let names = name as? [String], !names.isEmpty else { return false }
        return names.allSatisfy { plainName($0.hasPrefix(".") ? String($0.dropFirst()) : $0) }
    }

    /// Check a mesh rule with one name predicate or a conjunction of them.
    private static func meshNamedRule(_ rule: [String: Any], action: Set<String>) -> Bool {
        let match = rule.filter { !action.contains($0.key) }
        if meshNameMatch(match) { return true }
        guard Set(match.keys) == ["type", "mode", "rules"], match["type"] as? String == "logical",
              match["mode"] as? String == "and", let own = match["rules"] as? [[String: Any]], (1...4).contains(own.count),
              let first = own.first, meshNameMatch(first) else { return false }
        return own.dropFirst().allSatisfy { meshNameMatch($0, inverted: true) || meshNameMatch($0) }
    }

    /// Check the peer-address lookup and its response tests as emitted by the compiler.
    private static func netbirdResponseRule(_ rule: [String: Any]) -> Bool {
        guard rule["type"] as? String == "logical", rule["mode"] as? String == "and",
              let children = rule["rules"] as? [[String: Any]], (2...5).contains(children.count),
              let first = children.first, Set(first.keys) == ["domain_suffix"],
              let zone = nameList(first["domain_suffix"]), zone.count <= 2,
              let ask = children.firstIndex(where: { Set($0.keys) == ["inbound", "query_type"] }), ask > 0,
              children[ask]["inbound"] as? [String] == ["tun"], children[ask]["query_type"] as? [String] == ["A"],
              children[1..<ask].allSatisfy({ child in
                  trueFlag(child["invert"]) && (Set(child.keys) == ["domain", "invert"] && nameList(child["domain"]) != nil
                      || Set(child.keys) == ["domain_suffix", "invert"] && nameList(child["domain_suffix"]) != nil)
              }) else { return false }
        let base: Set<String> = ["type", "mode", "rules", "action"]
        let keys = Set(rule.keys)
        if rule["action"] as? String == "evaluate" {
            return ask == children.count - 1 && keys == base.union(["server", "disable_optimistic_cache"])
                && ["dns-netbird", "dns-tailnet"].contains(rule["server"] as? String ?? "") && trueFlag(rule["disable_optimistic_cache"])
        }
        guard ask == children.count - 2, let match = children.last, trueFlag(match["match_response"]) else { return false }
        let evidence = Set(match.keys)
        let validMatch = evidence == ["match_response"]
            || evidence == ["match_response", "ip_cidr"] && (match["ip_cidr"] as? [String])?.isEmpty == false
            || evidence == ["match_response", "ip_accept_any"] && trueFlag(match["ip_accept_any"])
        let fake = Set(rule.keys) == ["type", "mode", "rules", "server", "rewrite_ttl"]
            && rule["server"] as? String == "fake" && !isFlag(rule["rewrite_ttl"]) && rule["rewrite_ttl"] as? Int == 1
            && evidence == ["match_response", "ip_cidr"]
        return validMatch && (fake || keys == base && rule["action"] as? String == "respond"
            || keys == base.union(["rcode"]) && rule["action"] as? String == "predefined" && rule["rcode"] as? String == "REFUSED")
    }

    /// tsnet's own folder for [uid]'s engine (tailnet lock state, certificates), beside the engine's working files.
    static func tailscaleFolder(_ account: String?) -> String { "tailscale" + (account.map { "-" + $0 } ?? "") }

    static func validAccount(_ id: String) -> Bool {
        id.utf8.count == 8 && id.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }

    private static func tailscaleID(_ folder: String?) -> String? {
        if folder == "tailscale" { return "" }
        guard let folder, folder.hasPrefix("tailscale-") else { return nil }
        let id = String(folder.dropFirst("tailscale-".count))
        return validAccount(id) ? id : nil
    }

    static func tailscaleDirectory(_ uid: uid_t, account: String = "") -> String {
        "tailscale-\(uid)" + (account.isEmpty ? "" : "-" + account)
    }

    static func matchesState(_ name: String, uid: uid_t, account: String?) -> Bool {
        if let account { return name == tailscaleDirectory(uid, account: account) }
        let base = tailscaleDirectory(uid)
        return name == base || name.hasPrefix(base + "-")
    }

    /// Read the checked configuration, including when it came from the unattended seal.
    static func tailscaleAccount(_ checked: String) throws -> String? {
        guard let root = try JSONSerialization.jsonObject(with: Data(checked.utf8)) as? [String: Any] else { throw Fail("Invalid configuration") }
        for (key, value) in root where ["endpoints", "outbounds"].contains(key.lowercased()) {
            for item in value as? [[String: Any]] ?? [] {
                guard (item.first { $0.key.lowercased() == "type" }?.value as? String)?.lowercased() == "tailscale" else { continue }
                if let dir = item.first(where: { $0.key.lowercased() == "state_directory" }) {
                    guard let id = tailscaleID(dir.value as? String) else { throw Fail("Invalid state folder") }
                    return id
                }
                return ""
            }
        }
        return nil
    }

    /// The tun's addresses: the compiler's two, and with `inbound` on the Tailscale endpoint a third, this node's own
    /// tailnet IPv4 alone (`Inbound.isTailnetAddress`), with the smaller packet size that goes with it.
    private static func tunAddressFits(_ tun: [String: Any], _ endpoints: [[String: Any]]) -> Bool {
        guard let address = tun["address"] as? [String] else { return false }
        guard let inbound = endpoints.first(where: { $0["inbound"] != nil }) else { return address == tunAddress }
        guard (inbound["type"] as? String)?.lowercased() == "tailscale", isFlag(inbound["inbound"]), inbound["inbound"] as? Bool == true,
              !isFlag(tun["mtu"]), tun["mtu"] as? Int == inboundMtu, address.count == tunAddress.count + 1,
              Array(address.dropLast()) == tunAddress, let extra = address.last, extra.hasSuffix("/32") else { return false }
        return Inbound.isTailnetAddress(String(extra.dropLast(3)))
    }

    static let inboundMtu = 1280

    /// [run] (a checked config) with incoming connections only for [node], the address the extension has saved for this
    /// user's node. Any other, or nil (switched off, or not known): the option and the address are taken out and the
    /// packet size is the usual one, so a sealed copy made while the switch was on opens nothing.
    static func inbound(_ run: String, node: String?) throws -> String {
        let refused = Fail("The configuration was refused")
        guard var root = try? JSONSerialization.jsonObject(with: Data(run.utf8)) as? [String: Any] else { throw refused }
        // The compiler's spelling: a config that spells these another way was checked, and is treated as asking too.
        func key(_ o: [String: Any], _ name: String) -> String? { o.keys.first { $0.lowercased() == name } }
        guard let section = key(root, "endpoints"), var endpoints = root[section] as? [[String: Any]],
              endpoints.contains(where: { key($0, "inbound") != nil }),
              let list = key(root, "inbounds"), var inbounds = root[list] as? [[String: Any]],
              let at = inbounds.firstIndex(where: { o in key(o, "type").flatMap { o[$0] as? String }?.lowercased() == "tun" }),
              let addresses = key(inbounds[at], "address"), let extra = (inbounds[at][addresses] as? [String])?.last else { return run }
        if let node, extra == "\(node)/32" { return run }
        for i in endpoints.indices { if let k = key(endpoints[i], "inbound") { endpoints[i][k] = nil } }
        inbounds[at][addresses] = tunAddress
        inbounds[at][key(inbounds[at], "mtu") ?? "mtu"] = 9000
        root[section] = endpoints
        root[list] = inbounds
        guard let data = try? JSONSerialization.data(withJSONObject: root, options: [.withoutEscapingSlashes, .sortedKeys]),
              let text = String(data: data, encoding: .utf8) else { throw refused }
        return text
    }

    /// Whether [run] (a checked config) has the engine take files.
    static func receivesFiles(_ run: String) -> Bool {
        tailscaleEndpoints(run).contains { o in o.contains { $0.key.lowercased() == "taildrop_receive" && $0.value as? Bool == true } }
    }

    /// Whether [run] (a checked config) has the engine offer this Mac as an exit node.
    static func advertisesExitNode(_ run: String) -> Bool {
        tailscaleEndpoints(run).contains { o in o.contains { $0.key.lowercased() == "advertise_exit_node" && $0.value as? Bool == true } }
    }

    /// "Reach your tailnet" is on: the tailnet's own addresses go to Tailscale. An exit route alone doesn't ask for that.
    static func reachesTailnet(_ run: String) -> Bool {
        guard let root = try? JSONSerialization.jsonObject(with: Data(run.utf8)) as? [String: Any],
              let route = root["route"] as? [String: Any], let rules = route["rules"] as? [[String: Any]] else { return false }
        let tags = tailscaleEndpoints(run).compactMap { $0["tag"] as? String }
        return rules.contains { rule in
            guard let tag = rule["outbound"] as? String, tags.contains(tag) else { return false }
            return (rule["ip_cidr"] as? [String])?.contains("100.64.0.0/10") == true
        }
    }

    static func sharesNetworks(_ run: String) -> [String] {
        tailscaleEndpoints(run).flatMap { item in
            item.first { $0.key.lowercased() == "advertise_routes" }?.value as? [String] ?? []
        }
    }

    /// A sealed copy can outlive both an edit and an Off.
    static func sharedNetworks(_ checked: String, allowed: [String]) throws -> String {
        guard !sharesNetworks(checked).allSatisfy(allowed.contains) else { return checked }
        let refused = Fail("The configuration was refused")
        guard var root = try JSONSerialization.jsonObject(with: Data(checked.utf8)) as? [String: Any] else { throw refused }
        for section in Array(root.keys) where section.lowercased() == "endpoints" {
            guard var items = root[section] as? [[String: Any]] else { throw refused }
            for i in items.indices {
                for key in Array(items[i].keys) where key.lowercased() == "advertise_routes" {
                    let kept = (items[i][key] as? [String] ?? []).filter(allowed.contains)
                    items[i][key] = kept.isEmpty ? nil : kept
                }
            }
            root[section] = items
        }
        return String(decoding: try JSONSerialization.data(withJSONObject: root, options: [.withoutEscapingSlashes, .sortedKeys]), as: UTF8.self)
    }

    private static func tailscaleEndpoints(_ config: String) -> [[String: Any]] {
        guard let root = try? JSONSerialization.jsonObject(with: Data(config.utf8)) as? [String: Any] else { return [] }
        return root.filter { $0.key.lowercased() == "endpoints" }.flatMap { $0.value as? [[String: Any]] ?? [] }
    }

    /// [checked] with files taken only while this user's choice is on (`allowed`): a sealed copy made while it was takes
    /// nothing once it is off.
    static func taildrop(_ checked: String, allowed: Bool) throws -> String {
        guard !allowed, tailscaleEndpoints(checked).contains(where: { $0.keys.contains { $0.lowercased().hasPrefix("taildrop_") } }) else { return checked }
        let refused = Fail("The configuration was refused")
        guard var root = try? JSONSerialization.jsonObject(with: Data(checked.utf8)) as? [String: Any] else { throw refused }
        for section in Array(root.keys) where section.lowercased() == "endpoints" {
            guard let items = root[section] as? [[String: Any]] else { throw refused }
            root[section] = items.map { $0.filter { !$0.key.lowercased().hasPrefix("taildrop_") } }
        }
        guard let data = try? JSONSerialization.data(withJSONObject: root, options: [.withoutEscapingSlashes, .sortedKeys]),
              let text = String(data: data, encoding: .utf8) else { throw refused }
        return text
    }

    /// [checked] with this Mac offered as an exit node only while this user's choice is on (`allowed`): a sealed copy
    /// made while it was offers nothing once it is off.
    static func exitNode(_ checked: String, allowed: Bool) throws -> String {
        guard !allowed, tailscaleEndpoints(checked).contains(where: { $0.keys.contains { $0.lowercased() == "advertise_exit_node" } }) else { return checked }
        let refused = Fail("The configuration was refused")
        guard var root = try? JSONSerialization.jsonObject(with: Data(checked.utf8)) as? [String: Any] else { throw refused }
        for section in Array(root.keys) where section.lowercased() == "endpoints" {
            guard let items = root[section] as? [[String: Any]] else { throw refused }
            root[section] = items.map { $0.filter { $0.key.lowercased() != "advertise_exit_node" } }
        }
        guard let data = try? JSONSerialization.data(withJSONObject: root, options: [.withoutEscapingSlashes, .sortedKeys]),
              let text = String(data: data, encoding: .utf8) else { throw refused }
        return text
    }

    /// What the engine runs for [uid]: the checked config with every Tailscale endpoint's folder that user's own, as its
    /// node identity already is. The revision and the sealed copy
    /// stay those of the checked config, so this is applied to what runs and nothing else.
    static func owned(_ checked: String, by uid: uid_t) throws -> String {
        let refused = Fail("The configuration was refused")
        guard var root = try? JSONSerialization.jsonObject(with: Data(checked.utf8)) as? [String: Any] else { throw refused }
        // Names were checked ASCII and unique regardless of case, which is how the engine reads them.
        for section in Array(root.keys) where ["endpoints", "outbounds"].contains(section.lowercased()) {
            guard let items = root[section] as? [Any] else { continue }
            root[section] = try items.map { item -> Any in
                guard var o = item as? [String: Any], (o.first { $0.key.lowercased() == "type" }?.value as? String)?.lowercased() == "tailscale" else { return item }
                var account = ""
                for key in Array(o.keys) where key.lowercased() == "state_directory" {
                    guard let id = tailscaleID(o.removeValue(forKey: key) as? String) else { throw refused }
                    account = id
                }
                o["state_directory"] = tailscaleDirectory(uid, account: account)
                // Each user's files land in their own folder; without the option there is none.
                for key in Array(o.keys) where key.lowercased() == "taildrop_directory" { o[key] = nil }
                if o.contains(where: { $0.key.lowercased() == "taildrop_receive" }) { o["taildrop_directory"] = Taildrop.directory(uid) }
                return o
            }
        }
        guard let data = try? JSONSerialization.data(withJSONObject: root, options: [.withoutEscapingSlashes, .sortedKeys]),
              let text = String(data: data, encoding: .utf8) else { throw refused }
        return text
    }

    /// A V2Ray hop as the compiler writes it.
    private static func vmessHop(_ hop: [String: Any]) -> Bool {
        guard let server = hop["server"] as? String, ipv4(server), publicIPv4(server),
              let port = hop["server_port"] as? Int, !isFlag(hop["server_port"]), (1...65535).contains(port),
              let id = hop["uuid"] as? String, id.wholeMatch(of: /[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/) != nil,
              hop["security"] as? String == "none", let alter = hop["alter_id"] as? Int, !isFlag(hop["alter_id"]), alter == 0,
              let transport = (hop["transport"] as? [String: Any]).flatMap(folded),
              transport["type"] as? String == "http", transport["method"] as? String == "GET", transport["path"] as? String == "/",
              let host = transport["host"] as? [String], host.count == 1,
              let headers = (transport["headers"] as? [String: Any]).flatMap(folded), headers.values.allSatisfy({ $0 is String }) else { return false }
        return true
    }

    /// The tag the compiler gives a Shadowsocks hop: `ss-` and the WireGuard endpoint's own `r-` tag. An imported server
    /// keeps the `r-` tag of its route, so no server starts with it.
    private static func isSsHop(_ o: [String: Any]) -> Bool {
        (o["type"] as? String)?.lowercased() == "shadowsocks" && (o["tag"] as? String)?.hasPrefix("ss-r-") == true
    }

    /// A Shadowsocks server behind a plugin, which carries TCP only.
    private static func tcpOnly(_ o: [String: Any]) -> Bool {
        (o["type"] as? String)?.lowercased() == "shadowsocks" && o["network"] as? String == "tcp" && o["plugin"] is String && !isSsHop(o)
    }

    /// The one address rule for a Shadowsocks server (Mullvad's catalogue, a saved hop, and this check): a plain dotted IPv4
    /// on the internet, and none of the IETF protocol-assignment or documentation ranges either.
    static func ssServer(_ address: String) -> Bool {
        ipv4(address) && publicIPv4(address)
            && !["192.0.0.", "192.0.2.", "198.51.100.", "203.0.113."].contains { address.hasPrefix($0) }
    }

    /// A Shadowsocks hop as the compiler writes it: UDP to a public IPv4 server on a real port, an AEAD cipher and a
    /// password, no plugin (a plugin would run a program, and carries TCP).
    private static func ssHop(_ hop: [String: Any]) -> Bool {
        guard let tag = hop["tag"] as? String, tag.hasPrefix("ss-r-"), tag.count > 5,
              let server = hop["server"] as? String, ssServer(server),
              let port = hop["server_port"] as? Int, !isFlag(hop["server_port"]), (1...65535).contains(port),
              ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"].contains(hop["method"] as? String ?? ""),
              let password = hop["password"] as? String, !password.isEmpty,
              hop["network"] as? String == "udp", hop["plugin"] == nil, hop["plugin_opts"] == nil else { return false }
        return true
    }

    /// An address on the internet: not this Mac, a local network, the carrier's shared range, a tailnet, multicast or
    /// the engine's stand-in addresses.
    private static func publicIPv4(_ address: String) -> Bool {
        let p = address.split(separator: ".").compactMap { Int($0) }
        guard p.count == 4 else { return false }
        return !(p[0] == 0 || p[0] == 10 || p[0] == 127 || p[0] >= 224 || (p[0] == 169 && p[1] == 254)
            || (p[0] == 172 && (16...31).contains(p[1])) || (p[0] == 192 && p[1] == 168) || (p[0] == 100 && (64...127).contains(p[1]))
            || (p[0] == 198 && (18...19).contains(p[1])))
    }

    private static func serverByName(_ value: Any?) -> Bool {
        guard let host = value as? String else { return false }
        return !host.contains(":") && !ipv4(host)
    }

    private static func ipv4(_ address: String) -> Bool {
        let parts = address.split(separator: ".", omittingEmptySubsequences: false)
        return parts.count == 4 && parts.allSatisfy { !$0.isEmpty && $0.allSatisfy { $0.isASCII && $0.isNumber } && UInt8($0) != nil && ($0 == "0" || $0.first != "0") }
    }

    /// Each item's tag: nil if one is missing, empty or given twice.
    private static func tags(_ items: [[String: Any]]) -> Set<String>? {
        var out: Set<String> = []
        for item in items {
            guard let tag = item["tag"] as? String, !tag.isEmpty, out.insert(tag).inserted else { return nil }
        }
        return out
    }

    /// Every rule naming a resolver (`server`), logical rules' own rules included, names one of `servers`.
    private static func namesOnly(_ servers: Set<String>, in rules: Any?) -> Bool {
        guard let rules else { return true }
        guard let list = rules as? [Any] else { return false }
        for case let rule as [String: Any] in list {
            guard let r = folded(rule) else { return false }
            if let s = r["server"], !servers.contains(s as? String ?? "") { return false }
            if !namesOnly(servers, in: r["rules"]) { return false }
        }
        return list.allSatisfy { $0 is [String: Any] }
    }

    /// The plugins the importer takes, and never v2ray-plugin's cert= (a file the engine would read as root). SIP003
    /// escapes with backslashes, which are dropped first so "c\ert=" can't slip past (as Manual.parseSs does).
    private static func checkPlugin(_ ss: [String: Any]) throws {
        let refused = Fail("The configuration was refused")
        if let plugin = ss["plugin"], !["obfs-local", "v2ray-plugin"].contains(plugin as? String ?? "") { throw refused }
        guard let opts = ss["plugin_opts"] else { return }
        guard let text = opts as? String else { throw refused }
        let names = text.replacingOccurrences(of: "\\", with: "").split(separator: ";", omittingEmptySubsequences: false)
            .map { $0.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? "" }
        if names.contains(where: { $0.trimmingCharacters(in: .whitespaces).lowercased() == "cert" }) { throw refused }
    }

    /// Every object at every depth: plain ASCII names, no two differing only in case, and no file path but the cache's.
    private static func walk(_ v: Any, cachePathAllowed: Bool) -> Bool {
        if let a = v as? [Any] { return a.allSatisfy { walk($0, cachePathAllowed: false) } }
        guard let o = v as? [String: Any] else { return true }
        guard o.keys.allSatisfy({ $0.unicodeScalars.allSatisfy(\.isASCII) }), folded(o) != nil else { return false }
        for (k, value) in o {
            let key = k.lowercased()
            let isPath = key == "path" || key.hasSuffix("_path") || key.hasSuffix("_directory") || key == "directory" || key == "torrc"
            // The V2Ray hop's HTTP header names the request path "/": a URL path, not a file.
            let hopPath = key == "path" && (o.first { $0.key.lowercased() == "type" }?.value as? String)?.lowercased() == "http" && value as? String == "/"
            let dohPath = hopPath || key == "path" && (o.first { $0.key.lowercased() == "type" }?.value as? String)?.lowercased() == "https" && (value as? String)?.hasPrefix("/") == true
            if isPath && !(cachePathAllowed && key == "path") && !dohPath && key != "state_directory" { return false }
            if !walk(value, cachePathAllowed: key == "cache_file") { return false }
        }
        return true
    }

    /// Whether [o] (names lowercased) holds only [schema]'s fields, each of its shape.
    private static func fits(_ o: [String: Any], _ schema: [String: Field]) -> Bool {
        o.allSatisfy { k, v in schema[k].map { fits(v, $0) } ?? false }
    }

    private static func fits(_ v: Any, _ field: Field) -> Bool {
        func scalar(_ v: Any) -> Bool { v is String || v is NSNumber }
        switch field {
        case .value: return scalar(v) || (v as? [Any])?.allSatisfy(scalar) == true
        case .object(let schema): return (v as? [String: Any]).flatMap(folded).map { fits($0, schema) } ?? false
        case .objects(let schema): return (v as? [Any])?.allSatisfy { fits($0, .object(schema)) } == true
        case .list: return v is [Any]
        }
    }

    /// Whether [v] is JSON's true or false: Foundation reads those as numbers too (and numbers as them).
    private static func isFlag(_ v: Any?) -> Bool {
        (v as? NSNumber).map { CFGetTypeID($0) == CFBooleanGetTypeID() } ?? false
    }

    /// The object with lowercased names, or nil if two names differ only in case.
    private static func folded(_ o: [String: Any]) -> [String: Any]? {
        var out: [String: Any] = [:]
        for (k, v) in o {
            let key = k.lowercased()
            guard out[key] == nil else { return nil }
            out[key] = v
        }
        return out
    }
}

nonisolated extension ConfigVet {
    /// Compare compiler-only facts with a fresh compiler result and verify the whole selected group against the bytes
    /// staged and the effective config given to the engine.
    static func verifyInstalled(_ proof: InstalledManifest, expected: InstalledManifest, checked: String, runtime: String,
                                routes: Set<String>, owner: uid_t, fakeBlock block: Int) -> Bool {
        guard proof == expected, let tag = proof.groupTag(for: routes), proof.wire[tag] != nil,
              proof.checkedDigest == .init(checked),
              let allowed = try? installedRuntimeMatches(runtime, checked: checked, owner: owner, block: block), allowed,
              let root = try? installedRoot(runtime), let wire = try? installedWire(root) else { return false }
        return wire == proof.wire
    }

    static func installedWireEvidence(_ checked: String, key: SymmetricKey? = nil) throws
        -> (transports: [String: InstalledManifest.Digest], retryInvariant: InstalledManifest.Digest) {
        var root = try installedRoot(checked)
        let transports = try installedWire(root, key: key)
        guard let outbounds = root["outbounds"] as? [[String: Any]] else { throw Fail("Invalid installed configuration") }
        root["outbounds"] = outbounds.map { outbound in
            guard isSsHop(outbound) else { return outbound }
            var stable = outbound
            stable["server"] = nil
            stable["server_port"] = nil
            return stable
        }
        return (transports, try installedDigest(root, key: key))
    }

    private static func installedRuntimeMatches(_ runtime: String, checked: String, owner: uid_t, block: Int) throws -> Bool {
        let effective = try owned(fakeBlock(checked, block), by: owner)
        if runtime.utf8.elementsEqual(effective.utf8) { return true }
        // EngineOutput may suppress native text for the lifetime of the engine, including on later reloads.
        var silent = try installedRoot(effective)
        silent = silent.filter { $0.key.lowercased() != "log" }
        silent["log"] = ["disabled": true]
        let prepared = try JSONSerialization.data(withJSONObject: silent, options: [.sortedKeys])
        return runtime.utf8.elementsEqual(prepared)
    }

    private static func installedRoot(_ config: String) throws -> [String: Any] {
        guard let object = try? JSONSerialization.jsonObject(with: Data(config.utf8)),
              let root = object as? [String: Any] else { throw Fail("Invalid installed configuration") }
        return root
    }

    private static func installedWire(_ root: [String: Any], key: SymmetricKey? = nil) throws
        -> [String: InstalledManifest.Digest] {
        let refused = Fail("Invalid installed configuration")
        var seen: Set<String> = []
        var wire: [String: InstalledManifest.Digest] = [:]
        for section in ["endpoints", "outbounds"] {
            guard let objects = root[section] as? [[String: Any]] else { throw refused }
            for object in objects {
                guard let tag = object["tag"] as? String, !tag.isEmpty, seen.insert(tag.lowercased()).inserted,
                      let kind = object["type"] as? String else { throw refused }
                switch kind {
                case "wireguard":
                    guard section == "endpoints" else { throw refused }
                case "shadowsocks", "vmess":
                    guard section == "outbounds" else { throw refused }
                default: continue
                }
                wire[tag] = try installedDigest(object, key: key)
            }
        }
        return wire
    }

    private static func installedDigest(_ object: [String: Any], key: SymmetricKey?) throws -> InstalledManifest.Digest {
        .init(try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes]), key: key)
    }
}

nonisolated extension ConfigVet {
    /// Whether [config] may be sealed for a start with no app open: never one that runs a proxy server, whose login the
    /// app keeps (the app seals a copy with its proxy routes refused instead).
    static func sealable(_ config: String) -> Bool {
        // Names read without regard to case, as the engine and `check` read them.
        guard let o = (try? JSONSerialization.jsonObject(with: Data(config.utf8))) as? [String: Any], let root = folded(o) else { return false }
        guard let outbounds = root["outbounds"] as? [Any] else { return root["outbounds"] == nil }
        return outbounds.allSatisfy { item in
            guard let x = (item as? [String: Any]).flatMap(folded) else { return false }
            return (x["type"] as? String)?.lowercased() != "socks"
        }
    }
}

// MARK: - The offline local-name previews

nonisolated extension ConfigVet {
    /// `check(_:)` itself, unless [allowManualPreview]: then also a config with the sections of the offline local-name
    /// preview (`Compiler.manualConnectPreview`; `manualDNSPreview` writes the same DNS section).
    /// Every rule is then either one of the exact shapes that preview writes (`ManualPreview`), all of a
    /// name's rules checked together, or a rule `check(_:)` accepts in the config with the preview's rules and resolvers
    /// taken out. Nothing is recognised by one field it carries: a preview rule that lost or changed any field is no
    /// longer one, and a name with preview rules must have all of them, so it can't pass as an ordinary rule either.
    @discardableResult
    static func check(_ config: String, allowManualPreview: Bool) throws -> String {
        guard allowManualPreview else { return try check(config) }
        return try checkLocalNames(config, production: false, allowsTailnetDNS: true)
    }

    private static func checkLocalNames(_ config: String, production: Bool, allowsTailnetDNS: Bool) throws -> String {
        let refused = Fail("The configuration was refused")
        guard config.utf8.count <= ConfigVet.maxSize, let parsed = try? JSONSerialization.jsonObject(with: Data(config.utf8)),
              walk(parsed, cachePathAllowed: false), let raw = parsed as? [String: Any], var root = folded(raw) else { throw refused }
        func section(_ key: String) throws -> [String: Any] {
            guard let v = root[key] else { return [:] }
            guard let o = (v as? [String: Any]).flatMap(folded) else { throw refused }
            return o
        }
        func list(_ v: Any?) throws -> [Any] {
            guard let v else { return [] }
            guard let a = v as? [Any] else { throw refused }
            return a
        }
        var dns = try section("dns"), route = try section("route")
        let dnsRules = try list(dns["rules"]), servers = try list(dns["servers"]), routeRules = try list(route["rules"])
        guard let manual = ManualPreview(dns: dnsRules, servers: servers, route: routeRules, final: route["final"] as? String,
                                          endpoints: try list(root["endpoints"]), outbounds: try list(root["outbounds"]),
                                          production: production, allowsTailnetDNS: allowsTailnetDNS)
        else { throw refused }
        guard !manual.isEmpty else { return try checkBase(config) }
        func kept(_ items: [Any], _ taken: Set<Int>) -> [Any] { items.indices.filter { !taken.contains($0) }.map { items[$0] } }
        dns["rules"] = kept(dnsRules, manual.dnsRules)
        dns["servers"] = kept(servers, manual.servers)
        route["rules"] = kept(routeRules, manual.routeRules)
        root["dns"] = dns
        root["route"] = route
        guard let rest = try? JSONSerialization.data(withJSONObject: root) else { throw refused }
        try checkBase(String(decoding: rest, as: UTF8.self), localNameBoot: manual.servers.compactMap { object(servers[$0]) })
        guard let data = try? JSONSerialization.data(withJSONObject: parsed, options: [.withoutEscapingSlashes, .sortedKeys]),
              let canonical = String(data: data, encoding: .utf8) else { throw refused }
        return canonical
    }

    /// The local names' rules and resolvers in a preview config, each one of the exact shapes the compiler writes for
    /// them (`Compiler.appendManualDNS`, `manualConnectionRules`, `ManualPolicy`), and the positions to take out before
    /// `check(_:)` reads the rest. Nil when anything has the look of one without being exactly one, or they don't fit
    /// together: every name has its whole group in DNS and in routing, in the compiler's order, one resolver of its own
    /// through the tunnel its connections are pinned to; the scope rules name exactly these names; the TCP/53 guard comes
    /// with them; nothing before a group can take its name, and no other rule uses its resolver.
    private struct ManualPreview {
        private(set) var dnsRules: Set<Int> = [], routeRules: Set<Int> = [], servers: Set<Int> = []
        var isEmpty: Bool { dnsRules.isEmpty && routeRules.isEmpty && servers.isEmpty }

        private struct Entry {
            let name: String
            let excluding: String?
            let tag: String?
            var pin: ManualPin? = nil
        }

        init?(dns: [Any], servers: [Any], route: [Any], final: String?, endpoints: [Any], outbounds: [Any],
              production: Bool, allowsTailnetDNS: Bool) {
            let dnsFolded = dns.map(ConfigVet.object), routeFolded = route.map(ConfigVet.object)
            let serverFolded = servers.map(ConfigVet.object), endpointFolded = endpoints.map(ConfigVet.object)
            // Anything that isn't an object is left to `check(_:)`, which refuses it.
            guard !(dnsFolded + routeFolded + serverFolded + endpointFolded).contains(where: { $0 == nil }) else { return nil }
            let d = dnsFolded.map { $0! }, r = routeFolded.map { $0! }, s = serverFolded.map { $0! }, e = endpointFolded.map { $0! }

            // Each section has one run of complete groups. Every rule in a group must carry the same carve-out.
            let lookups = d.map(ConfigVet.previewCarve)
            let connections = r.map(ConfigVet.previewCarve)
            var dnsEntries: [Entry] = [], dnsBlock = d.count..<d.count
            if let start = lookups.firstIndex(where: { ConfigVet.manualDNSStart($0.rule) != nil }) {
                var i = start
                while i < d.count, let name = ConfigVet.manualDNSStart(lookups[i].rule) {
                    let excluding = lookups[i].excluding
                    if ConfigVet.manualDNSUnplaced(lookups[i].rule) {
                        dnsEntries.append(Entry(name: name, excluding: excluding, tag: nil))
                        i += 1
                        continue
                    }
                    guard i + 5 < d.count, lookups[(i + 1)...(i + 5)].allSatisfy({ $0.excluding == excluding }),
                          let tag = ConfigVet.manualEvaluate(lookups[i + 1].rule, name),
                          ConfigVet.manualStandIn(lookups[i + 2].rule, name),
                          ConfigVet.manualRespond(lookups[i + 3].rule, name),
                          ConfigVet.manualAddressRefusal(lookups[i + 4].rule, name),
                          ConfigVet.manualTerminal(lookups[i + 5].rule, name) == tag else { return nil }
                    dnsEntries.append(Entry(name: name, excluding: excluding, tag: tag))
                    i += 6
                }
                dnsBlock = start..<i
            }
            var routeEntries: [Entry] = [], routeBlock = r.count..<r.count
            if let start = connections.firstIndex(where: { ConfigVet.manualRouteStart($0.rule) != nil }) {
                var i = start
                while i < r.count, let name = ConfigVet.manualRouteStart(connections[i].rule) {
                    let excluding = connections[i].excluding
                    if let tag = ConfigVet.manualResolve(connections[i].rule, name) {
                        guard i + 2 < r.count, connections[i + 1].excluding == excluding, connections[i + 2].excluding == excluding,
                              let pin = ConfigVet.manualPin(connections[i + 1].rule, name),
                              ConfigVet.manualNameRefusal(connections[i + 2].rule, name) else { return nil }
                        routeEntries.append(Entry(name: name, excluding: excluding, tag: tag, pin: pin))
                        i += 3
                    } else {
                        routeEntries.append(Entry(name: name, excluding: excluding, tag: nil))
                        i += 1
                    }
                }
                routeBlock = start..<i
            }

            // The scope rules (process and website refusals, the ownerless refusal, the trusted names' refusal) and the
            // guard: before their section's groups.
            var scopes: [ManualScope] = [], protected = 0, ownerless = 0
            // A website is an exact name and all under it, as a report's record and its wildcard can be: only the local
            // names' own list tells the two apart.
            let localNames = dnsEntries.map(\.name).sorted()
            func ours(_ scope: ManualScope) -> Bool { !scope.names.contains(where: ConfigVet.manualRecordName) || scope.names == localNames }
            var dnsTaken = Set(dnsBlock), routeTaken = Set(routeBlock)
            for (i, rule) in d.enumerated() where !dnsBlock.contains(i) {
                guard let scope = ConfigVet.manualDNSScope(rule), ours(scope) else { continue }
                guard i < dnsBlock.lowerBound else { return nil }
                scopes.append(scope)
                dnsTaken.insert(i)
            }
            for (i, rule) in r.enumerated() where !routeBlock.contains(i) {
                guard let (scope, kind) = ConfigVet.manualRouteScope(rule), ours(scope) else { continue }
                guard i < routeBlock.lowerBound else { return nil }
                scopes.append(scope)
                if kind == .protected { protected += 1 }
                if kind == .ownerless { ownerless += 1 }
                routeTaken.insert(i)
            }
            let guards = r.indices.filter { ConfigVet.manualTCPGuard(r[$0], production: production) }
            routeTaken.formUnion(guards)
            let resolvers = s.indices.filter { (s[$0]["tag"] as? String)?.hasPrefix("dns-rule-") == true }

            let names = dnsEntries.map(\.name)
            guard names == routeEntries.map(\.name) else { return nil }
            guard !names.isEmpty else {
                // No local names: nothing of theirs may be left either, and `check(_:)` reads the whole config.
                guard dnsTaken.isEmpty, routeTaken.isEmpty, resolvers.isEmpty else { return nil }
                return
            }
            let hasNetbird = s.contains { $0["type"] as? String == "netbird" && $0["tag"] as? String == "dns-netbird" }
            let reverseNames = names.filter(ConfigVet.previewReverse)
            guard ConfigVet.fitsLocalNames(total: names.count, reverse: reverseNames.count, reports: hasNetbird ? 2 : 1), Set(names).count == names.count,
                  zip(names, names.dropFirst()).allSatisfy({ a, b in (-ConfigVet.manualNameRank(a), a) < (-ConfigVet.manualNameRank(b), b) }) else { return nil }

            var pins: [String: ManualPin] = [:]
            let full = ["0.0.0.0/0"]
            let tailnet = e.first { $0["tag"] as? String == "home-ts" && $0["type"] as? String == "tailscale" }
            // An exit-only Tailscale endpoint leaves home access off. Home access also emits this exact resolver.
            let hasTailnetAccess = tailnet != nil && s.contains {
                Set($0.keys) == ["type", "tag", "endpoint", "accept_default_resolvers"]
                    && $0["type"] as? String == "tailscale" && $0["tag"] as? String == "dns-tailnet"
                    && $0["endpoint"] as? String == "home-ts"
                    && ConfigVet.isFlag($0["accept_default_resolvers"]) && $0["accept_default_resolvers"] as? Bool == false
            }
            let tailnetRanges = tailnet?["exit_node"] == nil ? ConfigVet.previewPrivateRanges : full
            let allowsReportRules = allowsTailnetDNS && hasTailnetAccess
            if production, !allowsReportRules && !hasNetbird {
                guard names.count <= 32, names.allSatisfy(ConfigVet.storedPreviewName),
                      dnsEntries.allSatisfy({ $0.excluding == nil }) else { return nil }
            }
            let nb = e.first { $0["tag"] as? String == "home-nb" && $0["type"] as? String == "netbird" }
            for (k, (lookup, connection)) in zip(dnsEntries, routeEntries).enumerated() {
                let record = ConfigVet.manualRecordName(lookup.name)
                if record && (!hasNetbird || lookup.excluding != nil) { return nil }
                guard lookup.tag == connection.tag, lookup.excluding == connection.excluding,
                      lookup.excluding.map({ $0.hasSuffix("." + lookup.name) && !ConfigVet.previewReverse(lookup.name) }) ?? true
                else { return nil }
                guard let tag = lookup.tag else { continue }
                guard let pin = connection.pin, !ConfigVet.previewReverse(lookup.name) else { return nil }
                if pin.endpoint == "home-wg", lookup.excluding != nil { return nil }
                if tag == "dns-tailnet" {
                    guard !record, pin.endpoint == "home-ts", allowsReportRules, pin.ranges == tailnetRanges else { return nil }
                } else if tag == "dns-netbird" {
                    guard record, hasNetbird, let nb, pin.endpoint == "home-nb",
                          pin.ranges == (nb["exit_node"] == nil ? ConfigVet.previewPrivateRanges : full) else { return nil }
                } else {
                    guard !record else { return nil }
                    guard tag == "dns-rule-\(k)", ConfigVet.storedPreviewName(lookup.name) else { return nil }
                    pins[tag] = pin
                }
            }
            guard resolvers.count == pins.count, Set(resolvers.compactMap { s[$0]["tag"] as? String }) == Set(pins.keys),
                  resolvers.allSatisfy({ i in
                      let server = s[i]
                      guard Set(server.keys) == ["type", "tag", "server", "detour"], let kind = server["type"] as? String, ["udp", "tcp"].contains(kind),
                            let address = server["server"] as? String, ConfigVet.localNameServer(address),
                            let tag = server["tag"] as? String, let pin = pins[tag], server["detour"] as? String == pin.endpoint
                      else { return false }
                      switch pin.endpoint {
                      case "home-wg":
                          return e.contains { $0["tag"] as? String == pin.endpoint && $0["type"] as? String == "wireguard" }
                      case "home-ts":
                          // A public resolver through its exit needs no access to the tailnet itself.
                          return hasTailnetAccess && pin.ranges == tailnetRanges
                              || hasNetbird && pin.endpoint == final && tailnet?["exit_node"] is String && pin.ranges == full
                                  && ConfigVet.previewOutsideResolver(address)
                      case "home-nb":
                          let outside = ConfigVet.previewOutsideResolver(address)
                          // A public resolver through NetBird's exit needs no access to its own network.
                          guard let nb = e.first(where: { $0["tag"] as? String == "home-nb" && $0["type"] as? String == "netbird" }),
                                outside || s.contains(where: { $0["type"] as? String == "netbird" && $0["endpoint"] as? String == "home-nb" })
                          else { return false }
                          return (!outside || pin.endpoint == final && nb["exit_node"] is String)
                              && pin.ranges == (nb["exit_node"] == nil ? ConfigVet.previewPrivateRanges : full)
                      default:
                          guard allowsReportRules || hasNetbird, pin.endpoint == final, pin.ranges == full,
                                ConfigVet.previewOutsideResolver(address) else { return false }
                          return e.contains { $0["tag"] as? String == pin.endpoint && ["wireguard", "openvpn-client"].contains($0["type"] as? String ?? "") }
                              || outbounds.compactMap(ConfigVet.object).contains {
                                  $0["tag"] as? String == pin.endpoint && $0["type"] as? String == "shadowsocks" && (kind == "tcp" ? ConfigVet.tcpOnly($0) : $0["network"] == nil)
                              }
                      }
                  }),
                  // The stand-in addresses come from the one fake resolver.
                  s.contains(where: { $0["type"] as? String == "fakeip" && $0["tag"] as? String == "fake" }) else { return nil }

            // One scope throughout, naming every local name; trusted names exactly when the DNS section hands the
            // tailnet's names to it (or refuses them while it is off), with their refusal in routing.
            func overlapsReverse(_ trusted: [String]) -> Bool {
                trusted.contains { suffix in
                    reverseNames.contains { $0 == suffix || $0.hasSuffix("." + suffix) || suffix.hasSuffix("." + $0) }
                }
            }
            let earlyTrusted = ConfigVet.manualTrusted(Array(d[..<dnsBlock.lowerBound]))
            guard earlyTrusted.map({ !overlapsReverse($0) }) ?? true else { return nil }
            let deferred = d.indices.contains(dnsBlock.upperBound)
                ? ConfigVet.manualTrusted([d[dnsBlock.upperBound]]).flatMap { overlapsReverse($0) ? $0 : nil }
                : nil
            let trusted = earlyTrusted ?? deferred
            // The ownerless refusal exactly when an app is blocked or held (`Compiler.manualConnectionRules`): its refusal
            // is the one before DNS (Block) or the one after the groups (a held route's), both every time.
            let blocksApps = r.contains { rule in
                let keys = Set(rule.keys)
                return (keys == ["process_path_regex", "action"] || keys == ["process_path_regex", "action", "no_drop"] && ConfigVet.trueFlag(rule["no_drop"]))
                    && rule["action"] as? String == "reject" && (rule["process_path_regex"] as? [String]).map { !$0.isEmpty } == true
            }
            let exclusions = dnsEntries.compactMap { entry in entry.excluding.map { [entry.name, $0] } }
                .sorted { $0[0] < $1[0] }
            guard scopes.allSatisfy({ $0 == scopes[0] }) || scopes.isEmpty, ownerless == (blocksApps ? 1 : 0),
                  scopes.first.map({ $0.names == names.sorted() && $0.trusted == trusted && $0.exclusions == exclusions }) ?? true,
                  protected == (trusted == nil ? 0 : 1) else { return nil }

            // The guard: once, before the groups, just before DNS is taken (by protocol, then UDP to port 53), and nothing
            // anywhere else takes DNS.
            guard guards.count == 1, let g = guards.first, g + 2 < r.count, g < routeBlock.lowerBound,
                  Set(r[g + 1].keys) == ["protocol", "action"], r[g + 1]["protocol"] as? String == "dns",
                  Set(r[g + 2].keys) == ["port", "network", "action"], !ConfigVet.isFlag(r[g + 2]["port"]), r[g + 2]["port"] as? Int == 53,
                  r[g + 2]["network"] as? String == "udp",
                  r.indices.filter({ r[$0]["action"] as? String == "hijack-dns" }) == [g + 1, g + 2] else { return nil }

            // `check(_:)` reads the first rules by position (what comes in through a tunnel, stale stand-ins): none of
            // these may come before them.
            let dnsFloor = e.isEmpty ? 0 : 1, routeFloor = e.isEmpty ? 1 : 2
            guard dnsTaken.allSatisfy({ $0 >= dnsFloor }), routeTaken.allSatisfy({ $0 >= routeFloor }) else { return nil }

            // The rest is ordinary: no rule uses a local name's resolver, and none before the groups takes a local name
            // (or anything, beyond refusing, the tailnet and stand-ins in DNS; programs, other inbounds and DNS in routing).
            // No rule has an own rule matching nothing but its inverse either: what is left of a scope rule whose names
            // were taken out (`check(_:)` takes one, and the compiler never writes one).
            let own = Set(pins.keys), mentioned = Set(names + names.map { "." + $0 })
            guard !(d.indices.filter { !dnsTaken.contains($0) }.map { d[$0] } + r.indices.filter { !routeTaken.contains($0) }.map { r[$0] })
                .contains(where: ConfigVet.manualHollow) else { return nil }
            // Before the groups, each rule is one of the exact shapes the compiler writes there (`ManualPreview.dnsBefore`,
            // `routeBefore`): a rule of any other shape could take a local name's lookups or connections (a parent's, a
            // child's, every app's) before its group, even one ordinary validation takes. After the groups nothing can.
            var tailnetRules = 0, reverseRules = 0
            for (i, rule) in d.enumerated() where !dnsTaken.contains(i) {
                guard !ConfigVet.manualUses(rule, own) else { return nil }
                guard i < dnsBlock.lowerBound else { continue }
                if hasNetbird {
                    if ConfigVet.netbirdResponseRule(rule) { continue }
                    if rule["server"] as? String == "dns-netbird", ConfigVet.meshNamedRule(rule, action: ["server"]) { continue }
                    if rule["action"] as? String == "predefined", rule["rcode"] as? String == "REFUSED",
                       ConfigVet.meshNamedRule(rule, action: ["action", "rcode"]) { continue }
                    if rule["action"] as? String == "predefined", rule["rcode"] as? String == "REFUSED",
                       let own = rule["rules"] as? [[String: Any]], let last = own.last,
                       Set(last.keys) == ["inbound", "query_type"], last["inbound"] as? [String] == ["tun"],
                       last["query_type"] as? [String] == ["A"],
                       ConfigVet.meshNamedRule(rule.merging(["rules": Array(own.dropLast())]) { $1 }, action: ["action", "rcode"]) { continue }
                }
                // The tailnet's own rule may name a local name: one that is the tailnet's suffix (its names are exactly
                // the trusted names, and the scope leaves that name to the tailnet, its connections refused in routing).
                guard let kind = Self.dnsBefore(rule, trusted: earlyTrusted), kind == .tailnet || !ConfigVet.manualMentions(rule, mentioned)
                else { return nil }
                if kind == .tailnet { tailnetRules += 1 }
                if kind == .reverse {
                    guard reverseNames.isEmpty else { return nil }
                    reverseRules += 1
                }
            }
            for (i, rule) in r.enumerated() where !routeTaken.contains(i) {
                guard !ConfigVet.manualUses(rule, own) else { return nil }
                guard i < routeBlock.lowerBound else { continue }
                if hasNetbird {
                    if rule["action"] as? String == "reject", ConfigVet.meshNamedRule(rule, action: ["action"]) { continue }
                    if rule["action"] as? String == "resolve", rule["server"] as? String == "dns-tailnet",
                       ConfigVet.meshNamedRule(rule, action: ["action", "server"]) { continue }
                    if Set(rule.keys) == ["type", "mode", "rules", "outbound"], rule["outbound"] as? String == "home-ts",
                       let own = rule["rules"] as? [[String: Any]], own.count == 2,
                       ConfigVet.meshNameMatch(own[0]), Set(own[1].keys) == ["ip_cidr"], own[1]["ip_cidr"] is [String] { continue }
                }
                guard !ConfigVet.manualMentions(rule, mentioned), Self.routeBefore(rule) else { return nil }
            }
            // The tailnet's names once (the trusted names themselves), its reverse zones once.
            guard tailnetRules <= 1, reverseRules <= 1 else { return nil }
            dnsRules = dnsTaken
            routeRules = routeTaken
            self.servers = Set(resolvers)
        }

        enum Before { case refusal, tailnet, reverse }

        /// A DNS rule the compiler writes before the local names' groups (`Compiler.dns`), but their scope rules: what
        /// comes in through a tunnel or from a blocked app, refused; the tailnet's names handed to it, or refused while it
        /// is off (the trusted names, [trusted]); its reverse zones handed to it.
        static func dnsBefore(_ rule: [String: Any], trusted: [String]?) -> Before? {
            let keys = Set(rule.keys)
            if keys == ["inbound", "action", "rcode"] || keys == ["process_path_regex", "action", "rcode"] {
                guard let list = (rule["inbound"] ?? rule["process_path_regex"]) as? [String], !list.isEmpty, !list.contains("tun"),
                      rule["action"] as? String == "predefined", rule["rcode"] as? String == "REFUSED" else { return nil }
                return .refusal
            }
            guard let names = rule["domain_suffix"] as? [String] else { return nil }
            switch keys {
            case ["domain_suffix", "server"]:
                guard rule["server"] as? String == "dns-tailnet" else { return nil }
                if names == ConfigVet.tailnetReverse { return .reverse }
                return trusted != nil && names == trusted ? .tailnet : nil
            case ["domain_suffix", "action", "rcode"]:
                guard rule["action"] as? String == "predefined", rule["rcode"] as? String == "NXDOMAIN", names.count == 1,
                      trusted != nil, names == trusted else { return nil }
                return .tailnet
            default: return nil
            }
        }

        /// A routing rule the compiler writes before the local names' scope rules and groups (`Compiler.routingRules`
        /// with no fallback, which the previews never have): refusals (what comes in through a tunnel, stale stand-ins,
        /// unspecified addresses, ping, blocked apps' and held proxies'; a deny-all's refusal of other programs is
        /// only in the protection previews, never here), DNS taken for the engine's resolver, blocked apps' local network let out, and the app's own tests
        /// (never from the tun).
        static func routeBefore(_ rule: [String: Any]) -> Bool {
            let keys = Set(rule.keys)
            let action = rule["action"] as? String
            func strings(_ key: String) -> [String]? {
                guard let list = rule[key] as? [String], !list.isEmpty else { return nil }
                return list
            }
            switch keys {
            case ["inbound", "action"]:
                return action == "reject" && strings("inbound").map { !$0.contains("tun") } == true
            case ["ip_cidr", "action", "no_drop"]:
                return action == "reject" && strings("ip_cidr") != nil && ConfigVet.trueFlag(rule["no_drop"])
            case ["network", "action"]:
                return action == "reject" && rule["network"] as? String == "icmp"
            case ["process_path_regex", "action"], ["process_path_regex", "ip_cidr", "action"]:
                return action == "reject" && strings("process_path_regex") != nil && (keys.count == 2 || strings("ip_cidr") != nil)
            case ["process_path_regex", "port", "action"]:
                return action == "reject" && strings("process_path_regex") != nil && rule["port"] as? [Int] == [53, 853]
                    && !(rule["port"] as? [Any] ?? []).contains(where: { ConfigVet.isFlag($0) })
            case ["process_path_regex", "ip_cidr", "outbound"]:
                return strings("process_path_regex") != nil && rule["outbound"] as? String == "direct"
                    && strings("ip_cidr").map { Set($0) == ConfigVet.localNetworks && $0.count == ConfigVet.localNetworks.count } == true
            case ["protocol", "action"]:
                return action == "hijack-dns" && rule["protocol"] as? String == "dns"
            case ["port", "network", "action"]:
                return action == "hijack-dns" && !ConfigVet.isFlag(rule["port"]) && rule["port"] as? Int == 53 && rule["network"] as? String == "udp"
            case ["inbound", "auth_user", "action", "server"], ["inbound", "auth_user", "outbound"]:
                guard let inbound = rule["inbound"] as? String, inbound != "tun", let users = strings("auth_user"), let tag = users.first else { return false }
                // A tunnel two routes share: its own name first, then "<tunnel>/<route>" for each of them, never another tunnel's.
                if users.count > 1 {
                    guard Set(users).count == users.count, users.dropFirst().allSatisfy({ $0.hasPrefix(tag + "/") && $0.count > tag.count + 1 }),
                          keys.contains("server") || rule["outbound"] as? String == tag else { return false }
                }
                return keys.contains("server") ? action == "resolve" && rule["server"] is String : rule["outbound"] is String
            default: return false
            }
        }
    }

    // The extension can't see the compiler or the stored rules: copies of their rules, pinned equal by
    // `ConfigVetTests.testPreviewVetMirrorsTheCompilersRules`.

    /// The tailnet's reverse zones (`Compiler.tailnetReverse`), handed to its resolver before the local names' groups.
    static let tailnetReverse = ["0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa"] + (64...127).map { "\($0).100.in-addr.arpa" }

    /// Whether [s] is a tailnet domain as `Compiler.tsSuffix` returns it: two labels at least, never ts.net itself or a
    /// country's public suffix of the usual form.
    static func tailnetSuffix(_ s: String) -> Bool {
        s.wholeMatch(of: /[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+/) != nil && s != "ts.net"
            && s.wholeMatch(of: /(co|com|net|org|gov|edu|ac|or|ne|go)\.[a-z]{2}/) == nil
    }

    /// Whether [s] is a resolver address a local-name rule may store (`DnsRules.server`): one IPv4 address in its plain
    /// spelling, never 0/8, loopback, multicast, Tailscale's own resolver or the broadcast address.
    static func localNameServer(_ s: String) -> Bool {
        let fields = s.split(separator: ".", omittingEmptySubsequences: false)
        guard fields.count == 4, fields.allSatisfy({ octet in
            (1...3).contains(octet.utf8.count) && octet.utf8.allSatisfy { (48...57).contains($0) } && UInt8(octet).map { String($0) == octet } == true
        }), let first = fields.first.flatMap({ UInt8($0) }) else { return false }
        return first != 0 && first != 127 && !(224...239).contains(first) && s != "100.100.100.100" && s != "255.255.255.255"
    }

    private static func object(_ v: Any) -> [String: Any]? { (v as? [String: Any]).flatMap(folded) }
    private static func trueFlag(_ v: Any?) -> Bool { isFlag(v) && v as? Bool == true }
    static let localNameActionKeys = ["action", "server", "rcode", "outbound", "rewrite_ttl", "no_drop",
                                      "strategy", "disable_cache", "disable_optimistic_cache"]
    private static let previewPrivateRanges = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"]

    static func previewOutsideResolver(_ address: String) -> Bool {
        guard localNameServer(address) else { return false }
        let octets = address.split(separator: ".").compactMap { Int($0) }
        return !(octets[0] == 10 || octets[0] == 172 && (16...31).contains(octets[1])
            || octets[0] == 192 && octets[1] == 168 || octets[0] == 100 && (64...127).contains(octets[1]))
    }

    static func previewReverse(_ name: String) -> Bool {
        ["in-addr.arpa", "ip6.arpa"].contains { name == $0 || name.hasSuffix("." + $0) }
    }

    /// The compiler puts a carved rule's action on the outer AND and keeps the original predicate as its first child.
    /// Other logical rules keep their original shape.
    static func previewCarve(_ rule: [String: Any]) -> (rule: [String: Any], excluding: String?) {
        guard rule["type"] as? String == "logical", rule["mode"] as? String == "and",
              let own = rule["rules"] as? [Any], own.count == 2, var match = object(own[0]),
              let outside = object(own[1]), Set(outside.keys) == ["domain_suffix", "invert"], trueFlag(outside["invert"]),
              let excluding = nameList(outside["domain_suffix"]), excluding.count == 1,
              Set(rule.keys).subtracting(["type", "mode", "rules"]).isSubset(of: localNameActionKeys),
              Set(match.keys).isDisjoint(with: localNameActionKeys) else { return (rule, nil) }
        for key in localNameActionKeys { match[key] = rule[key] }
        return (match, excluding[0])
    }

    private static let addressQueries = ["A", "AAAA"]

    /// Encode exact and wildcard predicates distinctly when checking order and paired rule groups.
    private static func manualRecordName(_ name: String) -> Bool { name.hasPrefix("=") || name.hasPrefix(".") }

    private static func manualNameRank(_ name: String) -> Int {
        name.utf8.count * 2 - (manualRecordName(name) ? 1 : 0)
    }

    private static func manualNames(_ rule: [String: Any]) -> [String]? {
        let exact = rule["domain"] == nil ? [] : nameList(rule["domain"])
        let suffixes = rule["domain_suffix"] == nil ? [] : rule["domain_suffix"] as? [String]
        guard let exact, let suffixes, !exact.isEmpty || !suffixes.isEmpty,
              !suffixes.isEmpty || rule["domain_suffix"] == nil,
              zip(suffixes, suffixes.dropFirst()).allSatisfy({ $0 < $1 }),
              suffixes.allSatisfy({ plainName($0.hasPrefix(".") ? String($0.dropFirst()) : $0) }) else { return nil }
        return (exact.map { "=" + $0 } + suffixes).sorted()
    }

    private static func manualName(_ rule: [String: Any]) -> String? {
        guard let names = manualNames(rule), names.count == 1, let name = names.first else { return nil }
        let base = manualRecordName(name) ? String(name.dropFirst()) : name
        guard base != "ts.net", !base.hasSuffix(".ts.net"),
              !manualRecordName(name) || storedPreviewName(base) else { return nil }
        return name
    }

    /// A group admits exactly one name predicate and the specified action or match fields.
    private static func manualKeys(_ rule: [String: Any], _ fields: Set<String>) -> Bool {
        let keys = Set(rule.keys)
        return keys == fields.union(["domain_suffix"]) || keys == fields.union(["domain"])
    }

    private static func storedPreviewName(_ name: String) -> Bool {
        func under(_ zone: String) -> Bool { name == zone || name.hasSuffix("." + zone) }
        return !under("localhost") && (!under("arpa") || under("home.arpa"))
    }

    private static func plainName(_ name: String) -> Bool {
        name.utf8.count <= 253 && name.split(separator: ".", omittingEmptySubsequences: false).allSatisfy {
            $0.utf8.count <= 63 && $0.wholeMatch(of: /[a-z0-9]([a-z0-9-]*[a-z0-9])?/) != nil
        }
    }

    /// A list of plain names, sorted and each once, as the compiler writes a scope.
    private static func nameList(_ v: Any?) -> [String]? {
        guard let names = v as? [String], !names.isEmpty, names.allSatisfy(plainName),
              zip(names, names.dropFirst()).allSatisfy({ $0 < $1 }) else { return nil }
        return names
    }

    // The DNS group of a name carried by a tunnel: HTTPS/SVCB answered empty, A/AAAA evaluated at its resolver, a
    // stand-in only for an evaluated answer with addresses, any other evaluated answer as it came, no answer refused,
    // then every other type asked at its resolver, never cached. A name no tunnel carries: refused.

    /// The name a DNS group starts with: its HTTPS/SVCB rule, or the refusal of a name no tunnel carries.
    private static func manualDNSStart(_ rule: [String: Any]) -> String? {
        if manualDNSUnplaced(rule) { return manualName(rule) }
        guard manualKeys(rule, ["query_type", "action", "rcode"]), rule["query_type"] as? [String] == ["HTTPS", "SVCB"],
              rule["action"] as? String == "predefined", rule["rcode"] as? String == "NOERROR" else { return nil }
        return manualName(rule)
    }

    private static func manualDNSUnplaced(_ rule: [String: Any]) -> Bool {
        manualKeys(rule, ["action"]) && rule["action"] as? String == "reject" && manualName(rule) != nil
    }

    private static func manualAddressMatch(_ rule: [String: Any], _ name: String) -> Bool {
        manualName(rule) == name && rule["query_type"] as? [String] == addressQueries
    }

    /// The resolver an evaluation asks.
    private static func manualEvaluate(_ rule: [String: Any], _ name: String) -> String? {
        guard manualKeys(rule, ["query_type", "action", "server", "disable_optimistic_cache"]),
              manualAddressMatch(rule, name), rule["action"] as? String == "evaluate", trueFlag(rule["disable_optimistic_cache"]) else { return nil }
        return rule["server"] as? String
    }

    private static func manualStandIn(_ rule: [String: Any], _ name: String) -> Bool {
        guard Set(rule.keys) == ["type", "mode", "rules", "server", "rewrite_ttl"], rule["type"] as? String == "logical",
              rule["mode"] as? String == "and", rule["server"] as? String == "fake", !isFlag(rule["rewrite_ttl"]), rule["rewrite_ttl"] as? Int == 1,
              let own = rule["rules"] as? [Any], own.count == 2, let match = object(own[0]), let evidence = object(own[1]) else { return false }
        return manualKeys(match, ["query_type"]) && manualAddressMatch(match, name)
            && Set(evidence.keys) == ["match_response", "ip_accept_any"] && trueFlag(evidence["match_response"]) && trueFlag(evidence["ip_accept_any"])
    }

    private static func manualRespond(_ rule: [String: Any], _ name: String) -> Bool {
        manualKeys(rule, ["query_type", "match_response", "action"]) && manualAddressMatch(rule, name)
            && trueFlag(rule["match_response"]) && rule["action"] as? String == "respond"
    }

    private static func manualAddressRefusal(_ rule: [String: Any], _ name: String) -> Bool {
        manualKeys(rule, ["query_type", "action"]) && manualAddressMatch(rule, name) && rule["action"] as? String == "reject"
    }

    /// The resolver the other types are asked at.
    private static func manualTerminal(_ rule: [String: Any], _ name: String) -> String? {
        guard manualKeys(rule, ["server", "disable_cache"]), manualName(rule) == name,
              trueFlag(rule["disable_cache"]) else { return nil }
        return rule["server"] as? String
    }

    // The routing group of a name carried by a tunnel: resolved at its resolver (IPv4, never from the optimistic cache),
    // connected through that tunnel only to the ranges it carries, else refused. A name no tunnel carries: refused.

    private static func manualTun(_ rule: [String: Any], _ name: String) -> Bool {
        rule["inbound"] as? String == "tun" && manualName(rule) == name
    }

    /// The name a routing group starts with: its resolution, or the refusal of a name no tunnel carries.
    private static func manualRouteStart(_ rule: [String: Any]) -> String? {
        guard let name = manualName(rule) else { return nil }
        return manualResolve(rule, name) != nil || manualNameRefusal(rule, name) ? name : nil
    }

    private static func manualResolve(_ rule: [String: Any], _ name: String) -> String? {
        guard manualKeys(rule, ["inbound", "action", "server", "strategy", "disable_optimistic_cache"]),
              manualTun(rule, name), rule["action"] as? String == "resolve", rule["strategy"] as? String == "ipv4_only",
              trueFlag(rule["disable_optimistic_cache"]) else { return nil }
        return rule["server"] as? String
    }

    /// The home tunnel a name's connections are pinned to.
    private struct ManualPin {
        let endpoint: String
        let ranges: [String]
    }

    private static func manualPin(_ rule: [String: Any], _ name: String) -> ManualPin? {
        guard Set(rule.keys) == ["type", "mode", "rules", "outbound"], rule["type"] as? String == "logical", rule["mode"] as? String == "and",
              let own = rule["rules"] as? [Any], own.count == 2, let match = object(own[0]), let ranges = object(own[1]),
              manualKeys(match, ["inbound"]), manualTun(match, name),
              Set(ranges.keys) == ["ip_cidr"], let cidrs = ranges["ip_cidr"] as? [String], !cidrs.isEmpty,
              let outbound = rule["outbound"] as? String else { return nil }
        return ManualPin(endpoint: outbound, ranges: cidrs)
    }

    private static func manualNameRefusal(_ rule: [String: Any], _ name: String) -> Bool {
        manualKeys(rule, ["inbound", "action", "no_drop"]) && manualTun(rule, name)
            && rule["action"] as? String == "reject" && trueFlag(rule["no_drop"])
    }

    /// TCP to the resolver the system is given: refused, never taken as DNS (`Compiler.manualTCPResolverRefusal`).
    private static func manualTCPGuard(_ rule: [String: Any], production: Bool) -> Bool {
        let fromTun = production ? rule["inbound"] as? [String] == ["tun"] : rule["inbound"] as? String == "tun"
        return Set(rule.keys) == ["inbound", "network", "port", "ip_cidr", "action", "no_drop"] && fromTun
            && rule["network"] as? String == "tcp" && !isFlag(rule["port"]) && rule["port"] as? Int == 53
            && rule["ip_cidr"] as? [String] == ["172.19.0.2/32", "fdfe:dcba:9876::2/128"]
            && rule["action"] as? String == "reject" && trueFlag(rule["no_drop"])
    }

    private struct ProtectedScope: Equatable {
        let names: [String]
        let excluding: String?
    }

    private static func protectedScope(_ rule: [String: Any], excluding: String?) -> ProtectedScope? {
        let scope = rule.filter { ["domain", "domain_suffix"].contains($0.key) }
        // Protected suffixes retain the order the earlier compiler used.
        let names = scope.keys.contains("domain") || (scope["domain_suffix"] as? [String])?.contains(where: { $0.hasPrefix(".") }) == true
            ? manualNames(scope) : (scope["domain_suffix"] as? [String]).flatMap { $0.allSatisfy(plainName) ? $0 : nil }
        guard let names, !names.isEmpty,
              excluding.map({ names.count == 1 && $0.hasSuffix("." + names[0]) }) ?? true
        else { return nil }
        return .init(names: names, excluding: excluding)
    }

    private static func protectedRouteScope(_ original: [String: Any]) -> ProtectedScope? {
        let (rule, excluding) = previewCarve(original)
        guard Set(rule.keys).subtracting(["domain", "domain_suffix"]) == ["inbound", "action", "no_drop"],
              rule["inbound"] as? String == "tun", rule["action"] as? String == "reject", trueFlag(rule["no_drop"])
        else { return nil }
        return protectedScope(rule, excluding: excluding)
    }

    private static func protectedDNSScope(_ original: [String: Any]) -> ProtectedScope? {
        let (rule, excluding) = previewCarve(original)
        guard Set(rule.keys).subtracting(["domain", "domain_suffix"]) == ["action", "rcode"],
              rule["action"] as? String == "predefined", rule["rcode"] as? String == "REFUSED"
        else { return nil }
        return protectedScope(rule, excluding: excluding)
    }

    /// A pause, deny-all or fallback has no home resolver to route through. Its DNS and TUN refusals
    /// cover the same suffixes, including any carve-outs supplied by a tailnet report.
    private static func protectedLocalNames(dns: [[String: Any]], route: [[String: Any]], allowsTailnetDNS: Bool) -> Bool {
        // A blocked website's lookups look like a record's: a record always has its connections refused as well.
        func record(_ scope: ProtectedScope) -> Bool { scope.names.contains(where: manualRecordName) }
        let routes = route.compactMap(protectedRouteScope).filter { allowsTailnetDNS || !record($0) }
        guard !routes.isEmpty else { return false }
        let lookups = dns.compactMap(protectedDNSScope).filter { !record($0) || routes.contains($0) }
        let names = routes.flatMap(\.names)
        guard lookups == routes, Set(names).count == names.count else { return false }
        if !allowsTailnetDNS {
            return routes.count == 1 && routes[0].excluding == nil && names.count <= 32 && names.allSatisfy(storedPreviewName)
        }
        return fitsLocalNames(total: names.count, reverse: names.filter(previewReverse).count, reports: 2)
    }

    /// The most names of each sort (ordinary and reverse) taken from one network's report, besides the 32 saved rules.
    static let maxTailnetNames = 256
    /// `reports`: how many networks report names, Tailscale alone or NetBird as well.
    private static func fitsLocalNames(total: Int, reverse: Int, reports: Int) -> Bool {
        reverse <= maxTailnetNames * reports && total - reverse <= maxTailnetNames * reports + 32
    }

    // The scope (`ManualPolicy.scope`): the local names, but those under a trusted name of the tailnet's.

    private struct ManualScope: Equatable {
        let names: [String]
        let exclusions: [[String]]
        let trusted: [String]?
    }

    private static func manualCoverage(_ o: [String: Any], trusted: [String]? = nil) -> ManualScope? {
        if Set(o.keys).isSubset(of: ["domain", "domain_suffix"]) {
            return manualNames(o).map { ManualScope(names: $0, exclusions: [], trusted: trusted) }
        }
        guard Set(o.keys) == ["type", "mode", "rules"], o["type"] as? String == "logical", o["mode"] as? String == "or",
              let own = o["rules"] as? [Any], !own.isEmpty else { return nil }
        var names: [String] = [], exclusions: [[String]] = []
        for (i, child) in own.enumerated() {
            guard let predicate = object(child) else { return nil }
            let (match, excluding) = previewCarve(predicate)
            guard Set(match.keys).isSubset(of: ["domain", "domain_suffix"]), let list = manualNames(match) else { return nil }
            if let excluding {
                guard list.count == 1, exclusions.last.map({ $0[0] < list[0] }) ?? true else { return nil }
                exclusions.append([list[0], excluding])
            } else if i != 0 { return nil }
            names += list
        }
        guard !exclusions.isEmpty, Set(names).count == names.count else { return nil }
        return ManualScope(names: names.sorted(), exclusions: exclusions, trusted: trusted)
    }

    private enum ManualScopeKind { case refusal, ownerless, protected }

    private static func manualScope(_ v: Any) -> ManualScope? {
        guard let o = object(v) else { return nil }
        if let scope = manualCoverage(o) { return scope }
        guard Set(o.keys) == ["type", "mode", "rules"], o["type"] as? String == "logical", o["mode"] as? String == "and",
              let own = o["rules"] as? [Any], own.count == 2, let names = object(own[0]), let trusted = object(own[1]),
              Set(trusted.keys) == ["domain_suffix", "invert"], trueFlag(trusted["invert"]),
              let trustedList = nameList(trusted["domain_suffix"]) else { return nil }
        return manualCoverage(names, trusted: trustedList)
    }

    /// The scope's inverse (`ManualPolicy.outsideScope`).
    private static func manualOutside(_ v: Any) -> ManualScope? {
        guard var o = object(v), trueFlag(o["invert"]) else { return nil }
        o["invert"] = nil
        return manualScope(o)
    }

    /// The local names under a trusted name (`ManualPolicy.protectedNames`).
    private static func manualProtected(_ v: Any) -> ManualScope? {
        guard let o = object(v), Set(o.keys) == ["type", "mode", "rules"], o["type"] as? String == "logical", o["mode"] as? String == "and",
              let own = o["rules"] as? [Any], own.count == 2, let names = object(own[0]), let trusted = object(own[1]),
              Set(trusted.keys) == ["domain_suffix"], let trustedList = nameList(trusted["domain_suffix"]) else { return nil }
        return manualCoverage(names, trusted: trustedList)
    }

    /// A website's match as the compiler writes it: the names and everything under them.
    private static func manualSite(_ v: Any, inverted: Bool = false) -> Bool {
        guard let o = object(v), Set(o.keys) == (inverted ? ["domain", "domain_suffix", "invert"] : ["domain", "domain_suffix"]),
              !inverted || trueFlag(o["invert"]), let names = o["domain"] as? [String], !names.isEmpty else { return false }
        return o["domain_suffix"] as? [String] == names.map { "." + $0 }
    }

    private static func manualProcesses(_ v: Any) -> Bool {
        guard let o = object(v), Set(o.keys) == ["process_path_regex"], let list = o["process_path_regex"] as? [String] else { return false }
        return !list.isEmpty
    }

    /// In DNS: a held proxy app's or a proxy's helper's lookups of local names, or those of a blocked website's names,
    /// refused; and the blocked website's own three rules, which leave the local names to their groups.
    private static func manualDNSScope(_ rule: [String: Any]) -> ManualScope? {
        guard rule["type"] as? String == "logical", rule["mode"] as? String == "and", let own = rule["rules"] as? [Any],
              (2...3).contains(own.count) else { return nil }
        if Set(rule.keys) == ["type", "mode", "rules", "action"], rule["action"] as? String == "reject" {
            if own.count == 2, manualProcesses(own[1]) { return manualScope(own[0]) }
            guard manualSite(own[0]), own.count == 2 || manualSite(own[2], inverted: true) else { return nil }
            return manualScope(own[1])
        }
        guard var site = object(own[0]), own.count == 2 || manualSite(own[1], inverted: true), let scope = manualOutside(own[own.count - 1])
        else { return nil }
        let types = site.removeValue(forKey: "query_type").map { $0 as? [String] }
        guard manualSite(site) else { return nil }
        switch Set(rule.keys) {
        case ["type", "mode", "rules", "server", "rewrite_ttl"]:
            guard rule["server"] as? String == "fake", !isFlag(rule["rewrite_ttl"]), rule["rewrite_ttl"] as? Int == 1,
                  types == .some(addressQueries) else { return nil }
        case ["type", "mode", "rules", "action", "rcode"]:
            guard rule["action"] as? String == "predefined",
                  rule["rcode"] as? String == "NOERROR" && types == .some(["HTTPS", "SVCB"]) || rule["rcode"] as? String == "REFUSED" && types == nil
            else { return nil }
        default: return nil
        }
        return scope
    }

    /// In routing, all from the tun only: a proxy app's or helper's connections to local names, a blocked website's,
    /// those with no program (the ownerless refusal), and those to local names under a trusted name, refused.
    private static func manualRouteScope(_ rule: [String: Any]) -> (ManualScope, ManualScopeKind)? {
        guard Set(rule.keys) == ["type", "mode", "rules", "action", "no_drop"], rule["type"] as? String == "logical",
              rule["mode"] as? String == "and", rule["action"] as? String == "reject", trueFlag(rule["no_drop"]),
              let own = rule["rules"] as? [Any], (2...4).contains(own.count), let tun = object(own[0]),
              Set(tun.keys) == ["inbound"], tun["inbound"] as? String == "tun" else { return nil }
        let rest = Array(own.dropFirst())
        if rest.count == 1 { return manualProtected(rest[0]).map { ($0, .protected) } }
        if rest.count == 2, manualProcesses(rest[1]) { return manualScope(rest[0]).map { ($0, .refusal) } }
        if manualSite(rest[0]), rest.count == 2 || manualSite(rest[2], inverted: true) { return manualScope(rest[1]).map { ($0, .refusal) } }
        guard rest.count == 3, let network = object(rest[1]), Set(network.keys) == ["network"], network["network"] as? [String] == ["tcp", "udp"],
              let programs = object(rest[2]), Set(programs.keys) == ["process_path_regex", "invert"], trueFlag(programs["invert"]),
              programs["process_path_regex"] as? [String] == ["."] else { return nil }
        return manualScope(rest[0]).map { ($0, .ownerless) }
    }

    /// The tailnet's names the DNS section hands to the tailnet (`Compiler.tailnetDomains`), or the tailnet's own domain
    /// it refuses while Tailscale is off: the scope's trusted names. Its reverse zones aren't among them.
    private static func manualTrusted(_ rules: [[String: Any]]) -> [String]? {
        for rule in rules {
            guard let names = rule["domain_suffix"] as? [String], !names.isEmpty else { continue }
            // The tailnet's names (`Compiler.tailnetDomains`): ts.net, its suffix, or both; not its reverse zones.
            if Set(rule.keys) == ["domain_suffix", "server"], rule["server"] as? String == "dns-tailnet", names != tailnetReverse {
                guard let list = nameList(names), list.count <= 2, list.allSatisfy({ $0 == "ts.net" || tailnetSuffix($0) }),
                      list.count(where: { $0 != "ts.net" }) <= 1 else { return nil }
                return list
            }
            // The tailnet's suffix while Tailscale is off.
            if Set(rule.keys) == ["domain_suffix", "action", "rcode"], rule["action"] as? String == "predefined", rule["rcode"] as? String == "NXDOMAIN" {
                return names.count == 1 && tailnetSuffix(names[0]) ? names : nil
            }
        }
        return nil
    }

    /// Whether one of [rule]'s own rules, at any depth, matches on nothing (inverted or not).
    private static func manualHollow(_ rule: [String: Any]) -> Bool {
        (rule["rules"] as? [Any] ?? []).contains { child in
            guard let o = object(child) else { return true }
            return Set(o.keys).subtracting(["invert"]).isEmpty || manualHollow(o)
        }
    }

    /// Whether [rule] or one of its own rules names one of [resolvers].
    private static func manualUses(_ rule: [String: Any], _ resolvers: Set<String>) -> Bool {
        if let server = rule["server"] as? String, resolvers.contains(server) { return true }
        return (rule["rules"] as? [Any] ?? []).contains { object($0).map { manualUses($0, resolvers) } ?? true }
    }

    /// Whether [rule] or one of its own rules matches one of [names] (as a name or a suffix, inverted or not).
    private static func manualMentions(_ rule: [String: Any], _ names: Set<String>) -> Bool {
        for key in ["domain", "domain_suffix"] {
            let values = rule[key] as? [String] ?? (rule[key] as? String).map { [$0] } ?? []
            if values.contains(where: names.contains) { return true }
        }
        return (rule["rules"] as? [Any] ?? []).contains { object($0).map { manualMentions($0, names) } ?? true }
    }
}

/// One command server's outward text policy. Its debug buffer and callbacks can outlive a service reload.
nonisolated final class EngineOutput: Sendable {
    enum Failure: String {
        case configuration = "The connection engine rejected this setup."
        case start = "The tunnel couldn't start. Try again."
        case reload = "The tunnel couldn't apply the change."
    }

    private struct NativeFailure: LocalizedError, CustomNSError {
        let category: Failure
        let errorCode: Int
        var errorDescription: String? { category.rawValue }
        var errorUserInfo: [String: Any] { [NSLocalizedDescriptionKey: category.rawValue] }
    }

    private let restricted = Mutex(false)

    var rawTextAllowed: Bool { restricted.withLock { !$0 } }

    /// The caller passes the exact config for this operation. A default endpoint can also load an assigned node name.
    static func protects(_ config: String) -> Bool {
        guard let root = try? JSONSerialization.jsonObject(with: Data(config.utf8)) as? [String: Any] else { return true }
        return root.contains { field in
            guard field.key.lowercased() == "endpoints" || field.key.lowercased() == "outbounds" else { return false }
            guard let endpoints = field.value as? [[String: Any]] else { return true }
            return endpoints.contains { endpoint in
                let types = endpoint.filter { $0.key.lowercased() == "type" }
                guard types.count == 1, let type = types.first?.value as? String, !type.isEmpty else { return true }
                return type.lowercased() == "tailscale"
            }
        }
    }

    /// Mark at admission, even if the operation cannot reach the engine.
    func restrict(for config: String) {
        if rawTextAllowed, Self.protects(config) { restricted.withLock { $0 = true } }
    }

    /// The override stays on the trusted side of ConfigVet and is never sealed.
    func prepare(_ checked: String) throws -> String {
        restrict(for: checked)
        guard !rawTextAllowed else { return checked }
        guard var root = try JSONSerialization.jsonObject(with: Data(checked.utf8)) as? [String: Any]
        else { throw Fail(Failure.configuration.rawValue) }
        root = root.filter { $0.key.lowercased() != "log" }
        root["log"] = ["disabled": true]
        return String(decoding: try JSONSerialization.data(withJSONObject: root, options: [.sortedKeys]), as: UTF8.self)
    }

    /// Only call around a native producer. Work such as vetting or file I/O keeps its own error and guidance.
    func native<T>(_ category: Failure, cacheRefused: ((Bool) -> Void)? = nil, _ body: () throws -> T) throws -> T {
        do { return try body() }
        catch {
            if let cacheRefused { cacheRefused(FakePool.refusedCache(error.localizedDescription)) }
            guard !rawTextAllowed else { throw error }
            throw NativeFailure(category: category, errorCode: (error as NSError).code)
        }
    }

    /// The engine sees the runtime override; only errors from its invocation are categorized.
    func runConfiguration<T>(_ checked: String, _ category: Failure, cacheRefused: ((Bool) -> Void)? = nil,
                             _ body: (String) throws -> T) throws -> T {
        let runtime = try prepare(checked)
        return try native(category, cacheRefused: cacheRefused) { try body(runtime) }
    }

    func trace(_ text: @autoclosure () -> String) -> String? {
        rawTextAllowed ? text() : nil
    }

    /// No reading or truncating an engine message when its origin is private.
    static func failure(_ text: @autoclosure () -> String?, protect: Bool, category: Failure) -> String {
        protect ? category.rawValue : Redact.clean(text())
    }
}
