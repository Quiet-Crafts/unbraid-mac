import CryptoKit
import Foundation

/// Route ids with a fixed meaning: Direct goes out unprotected, Block refuses every connection (a per-app firewall).
nonisolated let DIRECT = "direct"
nonisolated let BLOCK = "block"

/// Where a route exits. Only `provider` set = that provider's fastest server anywhere.
nonisolated struct Location: Codable, Hashable, Sendable {
    var provider = "nord"
    var countryId: Int?
    var countryCode: String?
    var country: String?
    var cityId: Int?
    var city: String?
    /// Provider-specific region or city id (Mullvad "se-got", PIA "de-frankfurt").
    var region: String?
    var group: String?
    /// NordVPN only: nil = NordLynx, else openvpn_udp / openvpn_tcp. Double VPN and Onion always use OpenVPN.
    var proto: String?
    var pinned: Server?
    var protonChoice: ProtonSourceIdentity.Saved?

    enum CodingKeys: String, CodingKey {
        case provider, countryId, countryCode, country, cityId, city, region, group, proto = "protocol", pinned, protonChoice
    }

    var pinCity: String? {
        guard provider == "pia", let p = pinned else { return nil }
        let city = p.city.trimmingCharacters(in: .whitespacesAndNewlines)
        return city.isEmpty ? nil : city
    }
    var pinName: String? { pinned.map { s in pinCity.map { "\($0) · \(s.name)" } ?? s.name } }
    var label: String { pinName ?? city.map { "\(country ?? "") · \($0)" } ?? country ?? "Fastest" }
    var code: String { countryCode ?? "··" }

    /// What makes two locations the same place: Nord ids are Nord's own; other providers' ids are derived, so those
    /// compare by code, city and region. Pins compare by server name.
    var ident: Location {
        var l = self
        if provider != "nord" { l.countryId = nil; l.cityId = nil }
        l.pinned = pinned.map { pin in
            let scoped = protonChoice != nil || pin.protonChoice != nil
            let host = scoped ? Catalog.identity(pin.host) ?? pin.host : ""
            // PIA uses one name in several cities.
            return Server(name: pin.name, host: host, ip: "", publicKey: "", load: -1, city: provider == "pia" ? pin.city : "", protonChoice: pin.protonChoice)
        }
        return l
    }

    /// A Nord pin belongs to its server group. A country or city can be used across groups.
    private var favouriteGroup: String? {
        if provider == "nord", pinned != nil { return group ?? "legacy_standard" }
        return ProtonSourceIdentity.plan(for: provider) != nil ? group : nil
    }

    /// Proton favourites keep their source, and a Nord pin its group. Other favourites still match across groups and protocols.
    var favKey: Location {
        var l = ident
        l.group = favouriteGroup
        l.proto = nil
        return l
    }
}

nonisolated struct Server: Codable, Hashable, Sendable {
    var name: String
    var host: String
    var ip: String
    var publicKey: String
    var load: Int
    var city = ""
    var country = ""
    /// For the server list only, never saved or compared: what the provider says about it ("Low packet loss", the
    /// hosting company), and `flagged` when that is a problem, so it is listed after the others.
    var note: String? = nil
    var flagged = false
    var protonChoice: ProtonSourceIdentity.Saved?
    /// A link from Proton's signed-in directory is reusable only against this publication.
    var protonListRevision: UUID?

    enum CodingKeys: String, CodingKey { case name, host, ip, publicKey, load, city, country, protonChoice, protonListRevision }

    static func == (a: Server, b: Server) -> Bool {
        a.name == b.name && a.host == b.host && a.ip == b.ip && a.publicKey == b.publicKey && a.load == b.load && a.city == b.city && a.country == b.country &&
            a.protonChoice == b.protonChoice && a.protonListRevision == b.protonListRevision
    }
    func hash(into h: inout Hasher) {
        h.combine(name); h.combine(host); h.combine(ip); h.combine(publicKey); h.combine(load); h.combine(city); h.combine(country)
        h.combine(protonChoice); h.combine(protonListRevision)
    }
}

/// A plain WireGuard peer, e.g. a FRITZ!Box export.
nonisolated struct WgPeer: Codable, Hashable, Sendable {
    var name: String
    var privateKey: String
    var address: [String]
    var publicKey: String
    var presharedKey: String?
    var endpoint: String
    var allowedIps: [String]
    var dns: [String] = []
    var mtu = 1420
    var keepalive: Int? = nil
    /// Random packets the engine sends before each handshake (the provider page's Junk packets switch); 0 = none. Set
    /// when a tunnel is picked from the page's setting, never saved with the peer.
    var junk = 0
    /// Carried inside V2Ray (VMess over TCP dressed as web traffic) to the endpoint, for networks that block VPNs. Set
    /// when a tunnel is picked with the provider page's Disguise on, from `disguise`; nil = a plain tunnel.
    var vmess: Vmess? = nil
    /// How the provider's server takes a disguised tunnel, whether or not Disguise is on now.
    var disguise: Disguise? = nil
    /// The UDP Shadowsocks hop of a Mullvad link picked with Disguise on.
    var ss: SsHop? = nil
    /// The port the provider's server takes multi-hop tunnels on (IVPN's `multihop_port`), and, once this tunnel goes to
    /// that port through an entry server's address, that entry's address. Never part of a route's own config: the
    /// picker never keeps, reuses or remembers a tunnel that has an entry.
    var hopPort: Int? = nil
    var hopEntry: String? = nil
    enum CodingKeys: String, CodingKey { case name, privateKey, address, publicKey, presharedKey, endpoint, allowedIps, dns, mtu, keepalive, vmess, disguise, ss, hopPort, hopEntry }

    var hasUsableSsHop: Bool {
        guard ss?.valid == true, vmess == nil, hopEntry == nil,
              let colon = endpoint.lastIndex(of: ":"), colon != endpoint.startIndex else { return false }
        let port = endpoint[endpoint.index(after: colon)...]
        return port.allSatisfy { $0.isASCII && $0.isNumber } && Int(port).map { (1...65535).contains($0) } == true
    }

    func hasInstalledDisguise(_ mode: DisguiseMode) -> Bool {
        switch mode {
        case .v2ray: return vmess != nil
        case .shadowsocks: return hasUsableSsHop
        }
    }
}

/// A provider's V2Ray server for a disguised WireGuard tunnel: its address, TCP port and the account-wide user id.
nonisolated struct Vmess: Codable, Hashable, Sendable {
    var server: String
    var port: Int
    var uuid: String

    /// A public IPv4 address, a TCP port and a user id in its usual form: all the compiler puts in the engine's config.
    var valid: Bool {
        Catalog.Entry.publicIPv4(server) && (1...65535).contains(port)
            && uuid.wholeMatch(of: /[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/) != nil
    }
}

/// How a server takes a disguised tunnel: its V2Ray server, and the WireGuard port behind it.
nonisolated struct Disguise: Codable, Hashable, Sendable {
    var vmess: Vmess
    var wgPort: Int
}

/// UDP Shadowsocks credentials for carrying a provider's WireGuard tunnel.
nonisolated struct SsHop: Codable, Hashable, Sendable {
    var server: String
    var port: Int
    var method: String
    var password: String

    private static let methods: Set<String> = ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"]

    var valid: Bool {
        ConfigVet.ssServer(server) && (1...65535).contains(port)
            && Self.methods.contains(method) && !password.isEmpty
    }
}

/// An imported OpenVPN profile (ExpressVPN, CyberGhost…): the raw .ovpn plus its login.
nonisolated struct OvpnProfile: Codable, Hashable, Sendable {
    var name: String
    var config: String
    var username = ""
    var password = ""
    /// The address a provider made the profile to dial, kept with it so a saved one can be checked against it. Nil for an
    /// imported file, and for one saved before this was kept.
    var entry: String?
}

/// A Shadowsocks server (e.g. an Outline access key).
nonisolated struct SsProfile: Codable, Hashable, Sendable {
    var name: String
    var server: String
    var port: Int
    var method: String
    var password: String
    var plugin: String?
    var pluginOpts: String?

    var label: String { Manual.hasLink(name) ? "Shadowsocks" : name }
}

/// A SOCKS5 proxy server the user entered: any address, this Mac's or another's. Its password is never part of the
/// setup: it is a keychain item of its own (`Socks5Secrets`, named by `item`), so it stays out of the setup file, the
/// engine records, backups without keys and what the extension seals.
nonisolated struct Socks5Profile: Codable, Hashable, Sendable {
    var name: String
    var host: String
    var port: Int
    /// Nil: the proxy takes no login.
    var username: String?
    /// Names the password's keychain item; not secret. A backup's restore gives each route a new one.
    var item: String
    /// The program that is the proxy, for one on this Mac (an app's bundle id or a tool's path, as `Setup.apps` keys
    /// them): it always goes Direct while the proxy runs, so its own traffic never comes back into it.
    var proxyApp: String? = nil

    /// The proxy listens on this Mac's own loopback: as the default route it needs `proxyApp`.
    var onThisMac: Bool { Self.isLocalHost(host) }

    static func isLocalHost(_ host: String) -> Bool {
        let h = host.lowercased()
        if h == "localhost" || h.hasSuffix(".localhost") { return true }
        if FilterServer.ipv4(h) { return h.hasPrefix("127.") }
        var v6 = in6_addr(), loopback = in6addr_loopback
        return inet_pton(AF_INET6, h, &v6) == 1 && memcmp(&v6, &loopback, MemoryLayout<in6_addr>.size) == 0
    }

    /// What the compiler may hand the engine: a name, an IPv4 or IPv6 address or a host name, a port, and a username the
    /// SOCKS5 login can carry (1 to 255 bytes).
    var valid: Bool {
        var v6 = in6_addr()
        let host = FilterServer.ipv4(host) || inet_pton(AF_INET6, host, &v6) == 1
            || host.range(of: #"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"#, options: .regularExpression) != nil
        return host && !name.trimmingCharacters(in: .whitespaces).isEmpty && (1...65535).contains(port)
            && username.map { (1...255).contains($0.utf8.count) } != false && UUID(uuidString: item) != nil
    }
}

/// One exit. Exactly one source: a provider `loc`, an imported `wg`/`ovpn`/`ss` server, a `socks5` proxy server, or
/// `tsExit`, a Tailscale exit node (its tailnet IP) reached through the built-in Tailscale client.
nonisolated struct Route: Codable, Hashable, Identifiable, Sendable {
    var id: String
    var loc = Location()
    var wg: WgPeer?
    var ovpn: OvpnProfile?
    var ss: SsProfile?
    var socks5: Socks5Profile?
    var tsExit: String?
    /// Display name of the `tsExit` node.
    var tsName: String?
    var nbExit: String?
    var nbName: String?
    /// An optional name for a provider route, independent of its location.
    var customName: String? = nil
    var hue = 0
    /// The provider's own ad and tracker blocking DNS (Mullvad blocklists, PIA MACE, IVPN AntiTracker).
    var filter: Bool? = nil
    /// The saved OwnServer whose config this route copies, so renaming or removing it reaches the route.
    var own: String?
    /// Whether unbraid checks that this own server still reaches the internet; nil follows the config (`checksInternet`).
    var checkInternet: Bool? = nil
    /// Restored from a backup saved without keys: it holds no secret and never runs until its own server gets its config
    /// again (`Setup.refilled`); its traffic is refused meanwhile (`LinkPicker.Blocked.keyLeftOut`).
    var keyless = false
    /// Another route this one's WireGuard tunnel goes through first ("Via"): the entry sees this Mac's address, this
    /// route's server only the entry's. Two hops at most; nil = straight to its server. Never straight when the entry
    /// isn't up (`Setup.viaProblem`, `LinkPicker`).
    var via: String? = nil
    /// The route goes through another configured route, even if its entry is currently unavailable.
    var viaMark: Bool { id != DIRECT && id != BLOCK && via != nil }
    /// With `via`: one tunnel the provider forwards from the entry's server to this one (IVPN's own multi-hop), instead
    /// of two tunnels. The entry route then needs no tunnel of its own.
    var viaNative = false

    enum CodingKeys: String, CodingKey { case id, loc, wg, ovpn, ss, socks5, tsExit, tsName, nbExit, nbName, customName, hue, filter, own, checkInternet, keyless, via, viaNative }

    var originalName: String {
        let own = wg?.name ?? ovpn?.name ?? ss?.label ?? socks5?.name
        return own ?? tsName ?? tsExit ?? nbExit.map { NbPicker.name(self, id: $0) } ?? loc.country ?? "Fastest"
    }
    var name: String { imported ? originalName : customName ?? originalName }
    /// Two routes can pin different servers in the same country.
    var choiceName: String { loc.pinName ?? name }
    var code: String { wg != nil ? "WG" : ovpn != nil ? "OV" : ss != nil ? "SS" : socks5 != nil ? "S5" : tsExit != nil ? "TS" : nbExit != nil ? "NB" : loc.code }
    /// Not tied to a provider account.
    var imported: Bool { wg != nil || ovpn != nil || ss != nil || socks5 != nil || meshExit }
    var meshExit: Bool { tsExit != nil || nbExit != nil }

    /// A provider name can be cleared. Imported routes with a shared server are renamed by the app at the server.
    mutating func rename(_ raw: String) {
        let name = Manual.cleanName(raw)
        if !imported {
            customName = name.isEmpty ? nil : name
        } else if !name.isEmpty {
            wg?.name = name; ovpn?.name = name; ss?.name = name
            if tsExit != nil { tsName = name }
            if nbExit != nil { nbName = name }
        }
    }

    /// Replace the source while keeping the route's identity, custom name and Via.
    func changingLocation(to location: Location) -> Route {
        Route(id: id, loc: location, customName: imported ? nil : customName, hue: hue,
              filter: !imported && loc.provider == location.provider ? filter : nil, via: via, viaNative: viaNative)
    }

    /// An own server whose tunnel is checked like a provider's: as the user chose, else when its config carries all
    /// traffic (a server that only reaches a home network would fail a check of the internet by design). Never moved
    /// to another server: there is none. Mesh exits aren't checked here.
    var checksInternet: Bool {
        guard imported, !meshExit else { return false }
        if let checkInternet { return checkInternet }
        // A Shadowsocks server and a proxy carry everything sent to them: a proxy that doesn't answer is shown as such.
        if ss != nil || socks5 != nil { return true }
        if let wg {
            return wg.allowedIps.contains { ["0.0.0.0/0", "::/0"].contains($0.trimmingCharacters(in: .whitespaces)) }
                || WgConf.coversPublicIPv4(wg.allowedIps)
        }
        return ovpn.map { Self.redirectsGateway($0.config) } ?? false
    }
    /// Whether an OpenVPN config asks for all traffic: a `redirect-gateway` directive (with or without the leading
    /// dashes), not one inside an inline block (a key, or a login whose name happens to read so) or a comment.
    static func redirectsGateway(_ config: String) -> Bool {
        var block: String?
        for raw in config.split(whereSeparator: \.isNewline) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if let open = block { if line.lowercased() == "</\(open)>" { block = nil }; continue }
            if line.hasPrefix("<"), line.hasSuffix(">"), !line.hasPrefix("</") { block = String(line.dropFirst().dropLast()).lowercased(); continue }
            var word = line.prefix { !$0.isWhitespace }[...]
            if word.hasPrefix("--") { word = word.dropFirst(2) }
            if word.lowercased() == "redirect-gateway" { return true }
        }
        return false
    }
    /// A route whose failing tunnel unbraid can replace with another server of the same place.
    var movable: Bool { !imported && loc.pinned == nil && loc.group != Nord.dedicatedIp }
    /// Who carries this route: the provider, or the kind of own server.
    var source: String {
        wg != nil ? "WireGuard" : ovpn != nil ? "OpenVPN" : ss != nil ? "Shadowsocks" : socks5 != nil ? "SOCKS5" : tsExit != nil ? "Tailscale" : nbExit != nil ? "NetBird" : Providers.short(loc.provider)
    }
}

/// A route's Via as the picker sets it: the entry route's id (nil = straight to the server), and whether it is one
/// tunnel by the provider's own multi-hop.
nonisolated struct ViaChoice: Equatable, Sendable {
    var entry: String?
    var native = false

    /// [r]'s Via once this choice is used: the route's own, as it is, while the choice is the one it opened with (a Via
    /// held for want of its entry, or a damaged one-tunnel Via, stays until the user picks another or None, so changing
    /// only the place never makes the route straight); otherwise the choice, one tunnel only with an entry and where
    /// [native] is possible.
    func applied(to r: Route, native possible: Bool = true) -> (via: String?, native: Bool) {
        if self == ViaChoice(entry: r.via, native: r.viaNative) { return (r.via, r.viaNative) }
        return (entry, entry != nil && native && possible)
    }
}

nonisolated struct Home: Codable, Hashable, Sendable {
    var tailscale = false
    /// Nil keeps the first account's original folder and sealed identity.
    var tsAccount: String?
    var tsAuthKey: String?
    /// The node identity the extension has sealed for this user and control server (`TsEnrolment`): while set, the auth
    /// key stays out of the configuration.
    var tsEnrolled: String?
    var tsMethod: TsLogin.Method?
    /// Self-hosted coordination server (Headscale); nil = Tailscale's.
    var tsControlUrl: String?
    /// The tailnet's MagicDNS domain in use: Tailscale's own as reported, another only once the user accepted it.
    var tsSuffix: String?
    var tsSuffixConfirmed: Bool = false
    /// LANs behind a Tailscale subnet router, e.g. 192.168.1.0/24, reached through Tailscale from anywhere.
    var subnets: [String] = []
    var wg: WgPeer?
    /// "Pause on trusted Wi-Fi": absent while off, so a setup without it is written as before. The names are not part
    /// of the setup (`NetworkRules.trustedWifi`); a backup holds neither.
    var pauseOnWifi: Bool?
    /// The last tailnet DNS report. It belongs to this Mac, like the Tailscale sign-in.
    var tsDns: TsDns?
    var netbird = false
    var nbManagementUrl: String?
    var nbSetupKey: String?
    var nbNew = false
    var nbPrivateKey: String?
    var nbBrowserSignIn: Int64?
    var nbSignInHost: String?
    var nbSignInApp: String?
    var nbHost: String?
    var nbSuffixAllowed: String?
    var nbDns: [TsDns.Route] = []
    var nbRefused = false
    var nbFilter: String?

    var netbirdReady: Bool { nbManagementUrl != nil && nbPrivateKey != nil }

    func nbServer(_ url: String?) -> Home {
        guard url != nbManagementUrl else { return self }
        var h = self
        h.nbManagementUrl = url; h.nbSetupKey = nil; h.nbPrivateKey = nil; h.nbNew = false
        h.nbSuffixAllowed = nil; h.nbRefused = false; h.nbFilter = nil
        return h
    }

    func withoutNetbird() -> Home {
        var h = self
        h.netbird = false; h.nbManagementUrl = nil; h.nbSetupKey = nil; h.nbPrivateKey = nil; h.nbNew = false
        h.nbBrowserSignIn = nil; h.nbSignInHost = nil; h.nbSignInApp = nil; h.nbHost = nil
        h.nbSuffixAllowed = nil; h.nbDns = []; h.nbRefused = false; h.nbFilter = nil
        return h
    }

    var nbAccount: String? {
        guard let nbManagementUrl, let nbPrivateKey else { return nil }
        return SHA256.hash(data: Data("\(nbManagementUrl)\n\(nbPrivateKey)".utf8)).prefix(12).map { String(format: "%02x", $0) }.joined()
    }
}

nonisolated extension Home {
    private enum CodingKeys: String, CodingKey {
        case tailscale, tsAccount, tsAuthKey, tsEnrolled, tsMethod, tsControlUrl, tsSuffix, tsSuffixConfirmed, subnets, wg, tsDns, pauseOnWifi
        case netbird, nbManagementUrl, nbSetupKey, nbNew, nbPrivateKey, nbBrowserSignIn, nbHost, nbSuffixAllowed, nbDns, nbRefused, nbFilter
    }

    func encode(to encoder: Encoder) throws {
        let dns = tsDns?.withRoutes
        if dns != nil, !Setup.localRules(encoder.userInfo) { throw Setup.UnsupportedDNSRules() }
        var c = encoder.container(keyedBy: CodingKeys.self)
        if encoder.userInfo[Setup.includeLocalTailscaleName] as? Bool == true { try c.encodeIfPresent(tsAccount, forKey: .tsAccount) }
        try c.encode(tailscale, forKey: .tailscale)
        try c.encodeIfPresent(tsAuthKey, forKey: .tsAuthKey)
        try c.encodeIfPresent(tsEnrolled, forKey: .tsEnrolled)
        try c.encodeIfPresent(tsMethod, forKey: .tsMethod)
        try c.encodeIfPresent(tsControlUrl, forKey: .tsControlUrl)
        try c.encodeIfPresent(tsSuffix, forKey: .tsSuffix)
        try c.encode(tsSuffixConfirmed, forKey: .tsSuffixConfirmed)
        try c.encode(subnets, forKey: .subnets)
        try c.encodeIfPresent(wg, forKey: .wg)
        try c.encodeIfPresent(pauseOnWifi, forKey: .pauseOnWifi)
        try c.encodeIfPresent(dns, forKey: .tsDns)
        if netbird { try c.encode(true, forKey: .netbird) }
        try c.encodeIfPresent(nbManagementUrl, forKey: .nbManagementUrl)
        try c.encodeIfPresent(nbSetupKey, forKey: .nbSetupKey)
        if nbNew { try c.encode(true, forKey: .nbNew) }
        try c.encodeIfPresent(nbPrivateKey, forKey: .nbPrivateKey)
        try c.encodeIfPresent(nbBrowserSignIn, forKey: .nbBrowserSignIn)
        try c.encodeIfPresent(nbHost, forKey: .nbHost)
        try c.encodeIfPresent(nbSuffixAllowed, forKey: .nbSuffixAllowed)
        if !nbDns.isEmpty { try c.encode(nbDns, forKey: .nbDns) }
        if nbRefused { try c.encode(true, forKey: .nbRefused) }
        try c.encodeIfPresent(nbFilter, forKey: .nbFilter)
    }
}

nonisolated struct Filter: Codable, Hashable, Sendable {
    var id: String? = nil
    var value = ""
    var routes = false
    var direct = false
    var directApps = false
    var apps: [String: Bool] = [:]

    init(id: String? = nil, value: String = "", routes: Bool = false, direct: Bool = false, directApps: Bool = false, apps: [String: Bool] = [:]) {
        self.id = id; self.value = value; self.routes = routes; self.direct = direct; self.directApps = directApps; self.apps = apps
    }
    init(from d: Decoder) throws {
        let c = try d.container(keyedBy: CodingKeys.self)
        id = try c.saved(.id, nil); value = try c.saved(.value, ""); routes = try c.saved(.routes, false); direct = try c.saved(.direct, false)
        directApps = try c.saved(.directApps, false); apps = try c.saved(.apps, [:])
    }
    var server: FilterServer? {
        guard let id else { return nil }
        if id == "own" { return FilterServer.own(value) }
        guard var server = FilterServer.presets.first(where: { $0.id == id }) else { return nil }
        if id == "nextdns" {
            let v = value.trimmingCharacters(in: .whitespacesAndNewlines)
            guard v.range(of: #"^[A-Za-z0-9]{1,32}$"#, options: .regularExpression) != nil else { return nil }
            server.path = "/" + v
        }
        return server
    }
    var coversRoutes: Bool { routes && server != nil }
    func through(_ app: String) -> Bool { server != nil && (apps[app] ?? directApps) }
}

nonisolated struct FilterServer: Hashable, Sendable {
    var id: String, name: String, blocks: String, address: String
    var tls: String?
    var path: String? = "/dns-query"
    var port: Int = 443
    static let presets: [FilterServer] = [
        .init(id: "adguard", name: "AdGuard DNS", blocks: "Ads and trackers", address: "94.140.14.14", tls: "dns.adguard-dns.com"),
        .init(id: "adguard-family", name: "AdGuard DNS Family", blocks: "Ads, trackers and adult sites", address: "94.140.14.15", tls: "family.adguard-dns.com"),
        .init(id: "cloudflare-security", name: "Cloudflare 1.1.1.2", blocks: "Malware", address: "1.1.1.2", tls: "security.cloudflare-dns.com"),
        .init(id: "cloudflare-family", name: "Cloudflare 1.1.1.3", blocks: "Malware and adult sites", address: "1.1.1.3", tls: "family.cloudflare-dns.com"),
        .init(id: "nextdns", name: "NextDNS", blocks: "What your NextDNS profile blocks", address: "45.90.28.0", tls: "dns.nextdns.io"),
        .init(id: "quad9", name: "Quad9", blocks: "Malware", address: "9.9.9.9", tls: "dns.quad9.net"),
    ]
    static func ipv4(_ value: String) -> Bool {
        let p = value.split(separator: ".", omittingEmptySubsequences: false)
        return p.count == 4 && p.allSatisfy { !$0.isEmpty && $0.allSatisfy { $0.isASCII && $0.isNumber } && UInt8($0) != nil && ($0 == "0" || $0.first != "0") }
    }
    var byName: Bool { !Self.ipv4(address) }
    private static let ownPattern = try? NSRegularExpression(pattern: #"^((?i:https|tls))://([A-Za-z0-9.-]+)(?::([0-9]{1,5}))?(/(?:[A-Za-z0-9._~!$&'()*+,;=:@/-]|%[0-9A-Fa-f]{2})*)?$"#)

    static func own(_ text: String) -> FilterServer? {
        let text = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if ipv4(text) { return .init(id: "own", name: text, blocks: "", address: text, tls: nil, path: nil, port: 53) }
        guard let m = ownPattern?.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)) else { return nil }
        func part(_ n: Int) -> String { Range(m.range(at: n), in: text).map { String(text[$0]) } ?? "" }
        let scheme = part(1).lowercased(), rawHost = part(2).lowercased(), rawPort = part(3), path = part(4)
        let host = String(rawHost.reversed().drop(while: { $0 == "." }).reversed())
        let hostPattern = #"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$"#
        guard ipv4(host) || host.range(of: hostPattern, options: .regularExpression) != nil,
              scheme == "https" || path.isEmpty else { return nil }
        let port = rawPort.isEmpty ? (scheme == "https" ? 443 : 853) : (Int(rawPort) ?? 0)
        guard (1...65535).contains(port) else { return nil }
        return .init(id: "own", name: text, blocks: "", address: host, tls: ipv4(host) && scheme == "https" ? nil : host,
                     path: scheme == "https" ? (path.isEmpty ? "/dns-query" : path) : nil, port: port)
    }
}

nonisolated struct Prefs: Codable, Hashable, Sendable {
    var threatProtection = true
    var customDns: [String] = []
    var filter = Filter()
    var effectiveFilter: Filter { filter.id == nil && !customDns.isEmpty ? Filter(id: "own", value: customDns[0], routes: true) : filter }
    var lan = true
    var directPing = false
    /// Local statistics; off until the user agrees, and nothing is recorded while off.
    var stats = false
    #if DEBUG
    var testAllRoutes = true
    #else
    var testAllRoutes = false
    #endif
    /// macOS kill switch (includeAllNetworks): nothing leaves outside the tunnel while it is up or reconnecting.
    var killSwitch = false
    /// The kill switch's Home level: blocked apps can't reach the home network either. See `killLevel`.
    var killSwitchHome = false
    /// Connect On Demand: macOS brings the tunnel back after sleep, network changes and restarts.
    var alwaysOn = false
    /// The user's own local DNS rules, written only when present.
    var dnsRules: [DnsRule] = []
    /// Use the tailnet's DNS rules when the compiler gate is open. An omitted setting means on.
    var tailnetDns = true
    var netbirdDns = true
    fileprivate var holdsFormat11DNS: Bool { !dnsRules.isEmpty || !tailnetDns }
}

/// One of the user's own servers, added in Settings and picked for any route (which keeps a copy of the config).
nonisolated struct OwnServer: Codable, Hashable, Identifiable, Sendable {
    var id: String
    var wg: WgPeer?
    var ovpn: OvpnProfile?
    var ss: SsProfile?
    /// Restored from a backup saved without keys: it holds no secret, and every route through it is blocked until its
    /// config is added again (`Setup.refilled`).
    var keyless = false

    enum CodingKeys: String, CodingKey { case id, wg, ovpn, ss, keyless }

    var name: String { wg?.name ?? ovpn?.name ?? ss?.label ?? "" }
    var kind: String { wg != nil ? "WireGuard" : ovpn != nil ? "OpenVPN" : "Shadowsocks" }
    var pickerKind: String { keyless ? "\(kind) · needs its config again" : kind }
    var code: String { wg != nil ? "WG" : ovpn != nil ? "OVPN" : "SS" }

    /// The same server as `o` in everything a backup without keys keeps: id, kind, name, address, public key, allowed
    /// addresses, MTU, DNS, Shadowsocks plugin and the rest (`withoutSecrets`), so a keyless server never takes the keys
    /// of another one that only shares its name or address.
    func sameAs(_ o: OwnServer) -> Bool {
        // Ask for a configuration when the Shadowsocks label is generic.
        if ss != nil && (ss?.name != o.ss?.name || ss?.label == "Shadowsocks") { return false }
        return withoutSecrets() == o.withoutSecrets()
    }
}

nonisolated struct Profile: Codable, Hashable, Sendable, Identifiable {
    var name: String
    var defaultRoute: String
    var apps: [String: String] = [:]
    /// Websites with a route of their own in this profile (see `Setup.sites`).
    var sites: [String: String] = [:]
    var id: String { name }

    enum CodingKeys: String, CodingKey { case name, defaultRoute, apps, sites }

    /// A profile without websites is written exactly as before they existed.
    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(name, forKey: .name); try c.encode(defaultRoute, forKey: .defaultRoute); try c.encode(apps, forKey: .apps)
        if !sites.isEmpty { try c.encode(sites, forKey: .sites) }
    }
}

/// Everything the user configures. Apps are keyed by bundle identifier, or by full path for a command-line tool.
nonisolated struct ProfileSwitch: Codable, Hashable, Sendable {
    var id: UUID
    var target: String
    var from: String?
    var when: Date
    var switched: Profile
    var previous: Profile? = nil
    var previousEngine: String? = nil
    /// The user's selection before the switch can be newer than the engine's last recorded setup.
    var before: Profile? = nil
    var beforePrefs: Prefs? = nil
    var switchedPrefs: Prefs? = nil

    func rollback(_ current: inout Setup, fallback: Setup) {
        var ran = fallback
        if let selection = before ?? previous {
            ran.profile = selection.name.isEmpty ? nil : selection.name
            ran.defaultRoute = selection.defaultRoute
            ran.apps = selection.apps
            ran.sites = selection.sites
        }
        // Older pending switches didn't record protection. Keep it rather than guess what they changed.
        ran.prefs = beforePrefs ?? current.prefs
        var switched = current
        switched.profile = target
        switched.defaultRoute = self.switched.defaultRoute
        switched.apps = self.switched.apps
        switched.sites = self.switched.sites
        switched.prefs = switchedPrefs ?? current.prefs
        current.back(to: ran, after: switched)
    }

    func confirmsPrevious(engine: String?, foreign: Bool, fallback: Bool, trusted: Bool) -> Bool {
        guard previous != nil, let expected = previousEngine, let engine else { return false }
        return !foreign && !fallback && trusted && engine == expected
    }

    enum Decision: Equatable { case waiting, applied, refused, stopped, superseded }

    func decide(current: Setup, running: Setup?, refused: Setup?, standIn: RunState.StandIn, stopped: Bool) -> Decision {
        guard current.pendingSwitch?.id == id, current.profile == target else { return .superseded }
        if stopped { return .stopped }
        if let refused, refused.pendingSwitch?.id == id, refused.profile == target { return .refused }
        if standIn != .none { return .waiting }
        if let running, (running.defaultRoute == current.defaultRoute && running.apps == current.apps && running.sites == current.sites) ||
            (running.defaultRoute == switched.defaultRoute && running.apps == switched.apps && running.sites == switched.sites) { return .applied }
        return .waiting
    }
}

nonisolated struct Setup: Codable, Hashable, Sendable {
    var routes = [Route(id: "nl", loc: Location(countryId: 153, countryCode: "NL", country: "Netherlands"))] {
        didSet {
            // Imports, sign-outs and server removal all remove routes through this value: websites on a route that went
            // follow their apps again, here and in every profile, so no rule ever names a route the setup lacks.
            if !Set(oldValue.map(\.id)).isSubset(of: Set(routes.map(\.id))) {
                let valid = Set(routes.map(\.id) + [DIRECT, BLOCK])
                sites = sites.filter { valid.contains($0.value) }
                tidyProfiles()
            }
        }
    }
    var defaultRoute = "nl"
    var apps: [String: String] = [:]
    /// Websites with a route of their own: address (as `Sites.clean` writes it) → a route's id, DIRECT or BLOCK. A
    /// website's route comes before its app's. Saved with each profile, like `apps`.
    var sites: [String: String] = [:]
    /// Starred countries, cities or pinned servers, shown first in the picker.
    var favorites = [
        Location(countryId: 228, countryCode: "US", country: "United States"),
        Location(countryId: 106, countryCode: "IT", country: "Italy"),
        Location(countryId: 153, countryCode: "NL", country: "Netherlands"),
    ]
    var home = Home()
    var prefs = Prefs()
    var servers: [OwnServer] = []
    var opts: [String: [String: String]] = [:]
    var profiles: [Profile] = []
    var profile: String? = nil
    var pendingSwitch: ProfileSwitch? = nil
    /// Private to this user's sealed setup; keeps profile requests valid across an unchanged relaunch.
    var profileSalt: String? = nil
    /// The hostname requested on this Mac, private to its authenticated local setup.
    var localTailscaleName: String? = nil
    /// A new install's setup, until its person chooses a route, app, website or profile, or signs in to or out of a provider:
    /// its one route is a sample, not a choice. A setup saved without this mark was used. Only this Mac's own file holds it.
    var pristine = false
    var testing: Set<String> = []
    /// Set when the setup was read: how many apps were blocked because their route couldn't be read. Not saved and not
    /// part of the setup's identity; the app tells the user once.
    var blockedForLostRoute = 0

    enum CodingKeys: String, CodingKey { case version, routes, defaultRoute, apps, sites, favorites, home, prefs, servers, opts, profiles, profile, pendingSwitch, profileSalt, localTailscaleName, pristine }

    /// The newest legacy format. Newer settings have their own stamps. 1: everything before websites
    /// (no number written). 2: websites. 4: a
    /// route with a Via (the number the Android app writes for it; 3 is its own, for websites and Block). 7: a proxy server
    /// route (Android's number for its own; 5 and 6 are Android's too). 8: Mullvad's Shadowsocks disguise is on (Android's
    /// 8 is its own; a build that reads 7 refuses it, so it never runs that setup's Mullvad routes as plain WireGuard).
    static let format = 8
    static let localAccountFormat = 12
    static let netbirdFormat = 13
    static let largeSitesFormat = 14
    /// Whether this build shows and runs NetBird. Tests override only their decoder.
    static let netbirdSupported = true
    static let readNetbird = CodingUserInfoKey(rawValue: "netbirdSupported")!
    /// The format a setup is written in: the lowest that holds what it has, so a setup without websites still opens in
    /// a build from before them, and one with them is refused there by a build that knows to check. A Via is 4: an older
    /// build would send that route straight to its server, so it refuses the file instead. A proxy server is 7: an older
    /// build reads a route of a kind it doesn't know as a provider route (its `loc`), and would send its apps there.
    /// Mullvad's Shadowsocks mode is 8 and wins over the rest, with or without a Mullvad route yet: an older build would
    /// read the toggle as an option it doesn't know and run plain WireGuard. IVPN's disguise, a mismatched alias and an
    /// imported `ss://` server keep the number they had.
    var format: Int {
        let portable = portableFormat
        if portable >= Self.netbirdFormat { return portable }
        // An older reader would discard a custom device name on its next save.
        if home.tsAccount != nil { return Self.localAccountFormat }
        return tailscaleHostname != "unbraid" ? Self.localRulesFormat : portable
    }

    private var portableFormat: Int {
        if holdsLargeSiteLists { return Self.largeSitesFormat }
        if usesNetbird { return Self.netbirdFormat }
        // DNS policy is 11 (Android's number) and wins over the older features.
        if holdsFormat11DNS { return Self.localRulesFormat }
        if opts.keys.contains(where: { disguiseMode($0) == .shadowsocks }) { return 8 }
        if routes.contains(where: { $0.socks5 != nil }) { return 7 }
        if routes.contains(where: { $0.via != nil }) { return 4 }
        let pending = [pendingSwitch?.switched, pendingSwitch?.previous, pendingSwitch?.before].compactMap { $0 }
        return sites.isEmpty && profiles.allSatisfy(\.sites.isEmpty) && pending.allSatisfy(\.sites.isEmpty) ? 1 : 2
    }

    /// Format 11 protects DNS policy and, in trusted local records, custom device names from being lost on downgrade.
    /// Formats 9 and 10 remain unsupported.
    static let localRulesFormat = 11

    /// 1.5.2 saves only 50 per profile and can drop rules when reading a larger list.
    private var holdsLargeSiteLists: Bool {
        let legacyMax = 50
        let pending = [pendingSwitch?.switched, pendingSwitch?.previous, pendingSwitch?.before].compactMap { $0 }
        return sites.count > legacyMax || profiles.contains { $0.sites.count > legacyMax } || pending.contains { $0.sites.count > legacyMax }
    }

    var usesNetbird: Bool {
        routes.contains { $0.nbExit != nil } || home.netbird || home.nbSetupKey != nil || home.nbPrivateKey != nil ||
            [prefs, pendingSwitch?.beforePrefs, pendingSwitch?.switchedPrefs].contains { $0?.dnsRules.contains { $0.via == .netbird } == true }
    }

    var holdsFormat11DNS: Bool {
        home.tsDns?.withRoutes != nil || prefs.holdsFormat11DNS || pendingHoldsFormat11DNS
    }

    /// Pending profile DNS settings require format 11 and cannot travel in a backup.
    var pendingHoldsFormat11DNS: Bool {
        pendingSwitch?.beforePrefs?.holdsFormat11DNS == true || pendingSwitch?.switchedPrefs?.holdsFormat11DNS == true
    }

    /// A setup saved in a format newer than this build reads: never read in part, and never saved over.
    struct Newer: Error, Equatable { var format: Int }

    /// The file includes DNS policy this build cannot apply, even if its version cannot be trusted.
    struct UnsupportedDNSRules: Error {}

    /// Profile request identity is not part of the setup the engine runs.
    static func == (lhs: Setup, rhs: Setup) -> Bool {
        lhs.routes == rhs.routes && lhs.defaultRoute == rhs.defaultRoute && lhs.apps == rhs.apps && lhs.sites == rhs.sites &&
        lhs.favorites == rhs.favorites && lhs.home == rhs.home && lhs.prefs == rhs.prefs &&
        lhs.servers == rhs.servers && lhs.opts == rhs.opts && lhs.profiles == rhs.profiles &&
        lhs.profile == rhs.profile && lhs.pendingSwitch == rhs.pendingSwitch && lhs.testing == rhs.testing &&
        lhs.localTailscaleName == rhs.localTailscaleName
    }

    func hash(into hasher: inout Hasher) {
        hasher.combine(routes); hasher.combine(defaultRoute); hasher.combine(apps); hasher.combine(sites); hasher.combine(favorites)
        hasher.combine(home); hasher.combine(prefs); hasher.combine(servers); hasher.combine(opts)
        hasher.combine(profiles); hasher.combine(profile); hasher.combine(pendingSwitch); hasher.combine(testing)
        hasher.combine(localTailscaleName)
    }

    /// Only the store includes the request salt. Engine records and revisions encode the operational setup.
    static let includeProfileSalt = CodingUserInfoKey(rawValue: "includeProfileSalt")!
    fileprivate static let includeLocalTailscaleName = CodingUserInfoKey(rawValue: "includeLocalTailscaleName")!

    /// An explicit projection for authenticated local records and their operational digests.
    /// The profile salt flag is independent and never opts a portable codec into this field.
    static func trustedEncoder(includeProfileSalt: Bool = false) -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.userInfo[Self.includeLocalTailscaleName] = true
        encoder.userInfo[Self.includeLocalDNSRules] = true
        if includeProfileSalt { encoder.userInfo[Self.includeProfileSalt] = true }
        return encoder
    }

    static func trustedDecoder() -> JSONDecoder {
        let decoder = JSONDecoder()
        decoder.userInfo[Self.includeLocalTailscaleName] = true
        decoder.userInfo[Self.includeLocalDNSRules] = true
        return decoder
    }

    private static let includeLocalDNSRules = CodingUserInfoKey(rawValue: "includeLocalDNSRules")!

    static func localRules(_ info: [CodingUserInfoKey: Any]) -> Bool { info[includeLocalDNSRules] as? Bool == true }

    /// Explicit DNS codec for portable projections and fixtures. Trusted local records already support format 11.
    static func localRulesEncoder(trusted: Bool) -> JSONEncoder {
        let encoder = trusted ? trustedEncoder(includeProfileSalt: true) : JSONEncoder()
        encoder.userInfo[includeLocalDNSRules] = true
        return encoder
    }

    /// Explicit portable reader for format 11. Such a setup always decodes strictly.
    static func localRulesDecoder(trusted: Bool) -> JSONDecoder {
        let decoder = trusted ? trustedDecoder() : JSONDecoder()
        decoder.userInfo[includeLocalDNSRules] = true
        return decoder
    }

    /// Read `data` whole and strictly, including the legacy formats.
    static func readWithLocalRules(_ data: Data, trusted: Bool) throws -> Setup {
        try SavedDecoding.$strict.withValue(true) { try localRulesDecoder(trusted: trusted).decode(Setup.self, from: data) }
    }

    var tailscaleHostname: String { localTailscaleName.flatMap(TsLogin.deviceName) ?? "unbraid" }

    /// Keep a private request in setup even when unused, without changing the engine identity then.
    var operationalTailscaleName: Setup {
        guard localTailscaleName != nil else { return self }
        var copy = self
        let hostname = tailscaleHostname
        copy.localTailscaleName = tailscale && hostname != "unbraid" ? hostname : nil
        return copy
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        let includesName = encoder.userInfo[Self.includeLocalTailscaleName] as? Bool == true
        let version = includesName ? format : portableFormat
        if version > 1 { try c.encode(version, forKey: .version) }
        try c.encode(routes, forKey: .routes); try c.encode(defaultRoute, forKey: .defaultRoute)
        try c.encode(apps, forKey: .apps); if !sites.isEmpty { try c.encode(sites, forKey: .sites) }
        try c.encode(favorites, forKey: .favorites)
        try c.encode(home, forKey: .home); try c.encode(prefs, forKey: .prefs)
        try c.encode(servers, forKey: .servers); try c.encode(Self.normalizedDisguise(opts), forKey: .opts)
        try c.encode(profiles, forKey: .profiles); try c.encodeIfPresent(profile, forKey: .profile)
        try c.encodeIfPresent(pendingSwitch, forKey: .pendingSwitch)
        if encoder.userInfo[Self.includeProfileSalt] as? Bool == true {
            try c.encodeIfPresent(profileSalt, forKey: .profileSalt)
            if pristine { try c.encode(true, forKey: .pristine) }
        }
        if includesName, localTailscaleName != nil {
            let name = tailscaleHostname
            if name != "unbraid" { try c.encode(name, forKey: .localTailscaleName) }
        }
    }

    func opt(_ provider: String, _ key: String) -> String? {
        guard let option = Providers.get(provider)?.option(key) else { return nil }
        if key == "disguise" { return disguiseMode(provider) == nil ? option.defaultValue : "on" }
        let value = opts[provider]?[key]
        if provider == "ivpn", key == "list", let value, Ivpn.validList(value) { return value }
        if provider == "ivpn", key == "port", let value, value == "auto" || (Int(value).map { (1...65535).contains($0) } ?? false) { return value }
        return value.flatMap { option.accepts($0) ? $0 : nil } ?? option.defaultValue
    }

    func renewalInterval(for provider: String) -> RenewalSchedule {
        let fallback = RenewalSchedule.initial(for: provider)
        guard provider == "ivpn" || provider == "airvpn",
              let value = opts[provider]?["rotate"] else { return fallback }
        return RenewalSchedule.allCases.first { $0.optionValue == value } ?? fallback
    }

    mutating func setRenewalInterval(_ interval: RenewalSchedule, for provider: String) {
        guard provider == "ivpn" || provider == "airvpn" else { return }
        opts[provider, default: [:]]["rotate"] = interval.optionValue
    }

    func disguiseMode(_ provider: String) -> DisguiseMode? {
        Self.disguiseMode(provider, opts: opts[provider] ?? [:])
    }

    static func disguiseMode(_ provider: String, opts: [String: String]) -> DisguiseMode? {
        guard let value = opts["disguise"], let mode = Providers.get(provider)?.disguiseMode else { return nil }
        return value == "on" || value == mode.rawValue ? mode : nil
    }

    private static func normalizedDisguise(_ options: [String: [String: String]]) -> [String: [String: String]] {
        var normalized = options
        for (provider, opts) in options where opts["disguise"] != "on" && disguiseMode(provider, opts: opts) != nil {
            normalized[provider]?["disguise"] = "on"
        }
        return normalized
    }

    func protects(_ route: Route) -> Bool {
        !route.imported && (route.filter ?? (opt(route.loc.provider, "protect") == "on"))
    }

    func route(_ id: String?) -> Route? { routes.first { $0.id == id } }

    var viaMarks: Set<String> { Set(routes.lazy.filter(\.viaMark).map(\.id)) }
    func routeOf(_ app: String) -> String { apps[app] ?? defaultRoute }
    var allAppsUseDefault: Bool { apps.values.allSatisfy { $0 == defaultRoute } }
    /// Nothing is assigned: said of the setup a pause runs, which holds only what is blocked (apps and websites), it
    /// means the pause needs no engine.
    var assignsNothing: Bool { apps.isEmpty && sites.isEmpty }
    /// Routes that carry traffic right now: the default plus any with apps or websites whose rules apply
    /// (`Sites.applied`): a rule shown as not applied starts no tunnel.
    var activeRoutes: [Route] { activeRoutes(tailnet: Sites.tailnet(of: self)) }
    /// The same, judged with the tailnet domain a compiler input carries (`Compiler.Input.websiteDomain`), as the
    /// compiler judges it: what it builds tunnels for.
    func activeRoutes(tailnet: String?) -> [Route] {
        let used = Set(apps.values).union(Sites.applied(self, tailnet: tailnet).values)
        let carrying = routes.filter { $0.id == defaultRoute || used.contains($0.id) || testing.contains($0.id) }
        // A route's Via entry runs too, though nothing is assigned to it (unless the Via can't be used: then the route
        // is refused and nothing runs for it). One tunnel through the provider's own multi-hop needs no entry tunnel.
        let entries = Set(carrying.filter { !$0.viaNative && viaProblem($0) == nil }.compactMap(\.via))
        return entries.isEmpty ? carrying : routes.filter { r in entries.contains(r.id) || carrying.contains { $0.id == r.id } }
    }

    /// Why `r`'s Via can't be used, or nil when it can (or it has none): the entry must be another route that goes
    /// straight to its server and is not a mesh exit, and `r` itself a WireGuard route. Checked before any provider is
    /// asked anything, and again once the tunnels are picked.
    func viaProblem(_ r: Route) -> String? {
        // A one-tunnel flag with no first route is damage, never a route that goes straight.
        if r.viaNative && r.via == nil { return "\(r.name)'s Via is damaged. Choose it again in its Via" }
        guard let v = r.via else { return nil }
        if r.nbExit != nil {
            return "A NetBird exit node can't use Via. To use this node, choose “Straight to the server” under Via first."
        }
        guard let e = route(v) else { return "\(r.name)'s first route was removed. Choose another in its Via" }
        let provider = Providers.get(r.loc.provider)
        if e.id == r.id || e.via != nil { return "\(r.name) can go through a route that goes straight to its server only" }
        if e.tsExit != nil { return "\(r.name) can't go through a Tailscale exit node" }
        if e.nbExit != nil { return "\(r.name) can't go through a NetBird exit node" }
        if r.viaNative {
            if r.imported || e.imported || e.loc.provider != r.loc.provider || provider?.nativeHop != true {
                return "One-tunnel multi-hop needs two routes of the same provider that offers it"
            }
            // The two countries are checked on the servers picked (`LinkPicker`), not on the places saved.
        }
        if e.ss?.plugin != nil { return "\(r.name) can't go through a Shadowsocks server with a plugin" }
        // The engine is only asked to run a tunnel inside another WireGuard tunnel here.
        if e.ovpn != nil || e.ss != nil || e.socks5 != nil || e.loc.proto?.hasPrefix("openvpn") == true { return "\(r.name) can go through a WireGuard route only" }
        if r.ovpn != nil || r.ss != nil || r.socks5 != nil || r.meshExit || r.loc.proto?.hasPrefix("openvpn") == true { return "Via works for WireGuard routes only" }
        // Its sign-up talks to the exit server itself, which would see this Mac's address.
        if !r.imported, provider?.viaUnsafe == true { return "\(provider?.name ?? r.loc.provider) routes can't use Via: setting one up contacts its server directly" }
        // A name would be looked up outside the entry, telling the local network where the tunnel goes; and the engine's
        // check of a tunnel inside another takes plain IPv4 addresses only.
        if let w = r.wg {
            let host = w.endpoint.split(separator: ":", omittingEmptySubsequences: false).dropLast().joined(separator: ":").trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            if !FilterServer.ipv4(host) { return "\(r.name) needs an IPv4 server address, not a name or an IPv6 address, to go through another route" }
        }
        return nil
    }

    /// Why the route [proposed] would take the place of can't be used, or a route using it as its entry can't.
    func viaProblemReplacing(_ proposed: Route) -> String? {
        var next = self
        if let i = next.routes.firstIndex(where: { $0.id == proposed.id }) { next.routes[i] = proposed }
        else { next.routes.append(proposed) }
        return next.viaProblem(proposed) ?? dependentViaProblem(proposed, in: next)
    }

    private func dependentViaProblem(_ proposed: Route, in next: Setup) -> String? {
        routes.lazy.filter { $0.via == proposed.id && viaProblem($0) == nil }.compactMap { next.viaProblem($0) }.first
    }

    /// [self] with [proposed] in place of the route of the same id, or unchanged with [refused] why when that would stop
    /// [proposed] or a route using it as its entry from working. A route already held for the Via it keeps isn't refused
    /// for that again when only its place or server changes.
    func withRoute(_ proposed: Route, refused: (String) -> Void) -> Setup {
        let previous = route(proposed.id)
        let checkProposed = previous == nil || viaProblem(previous!) == nil
            || previous!.via != proposed.via || previous!.viaNative != proposed.viaNative
        let why: String?
        if checkProposed {
            why = viaProblemReplacing(proposed)
        } else {
            var next = self
            if let i = next.routes.firstIndex(where: { $0.id == proposed.id }) { next.routes[i] = proposed }
            why = dependentViaProblem(proposed, in: next)
        }
        if let why { refused(why); return self }
        var next = self
        if let i = next.routes.firstIndex(where: { $0.id == proposed.id }) { next.routes[i] = proposed }
        else { next.routes.append(proposed) }
        if let why = next.exitRefusal(from: self) { refused(why); return self }
        return next
    }

    /// [self] with route [id]'s Via set to [via] ([native]: one tunnel by the provider's own multi-hop), or unchanged
    /// with [refused] why when that would stop the route or a route using it as its entry from working. Going straight
    /// is always available.
    func withVia(_ id: String, _ via: String?, native: Bool = false, refused: (String) -> Void) -> Setup {
        guard let r = route(id) else { return self }
        var proposed = r
        proposed.via = via
        proposed.viaNative = via != nil && native
        if via == nil, r.nbExit == nil {
            var next = self
            if let i = next.routes.firstIndex(where: { $0.id == id }) { next.routes[i] = proposed }
            return next
        }
        return withRoute(proposed, refused: refused)
    }

    /// The Tailscale exit node in use, if an active route goes out through one (Tailscale allows one at a time).
    var tsExit: String? { activeRoutes.lazy.compactMap(\.tsExit).first }
    /// Tailscale runs for home access or for an exit-node route.
    var tailscale: Bool { home.tailscale || tsExit != nil }
    /// An exit requested by an active NetBird route.
    var nbExit: String? { activeRoutes.lazy.compactMap(\.nbExit).first }
    /// NetBird can run for home access or a requested exit once it can sign in.
    var netbird: Bool { (home.netbird || nbExit != nil) && home.netbirdReady }

    /// Why a change from [old] is refused: it would newly set two exit nodes of one network against each other, and the
    /// second route's apps would only be blocked.
    func exitRefusal(from old: Setup) -> String? {
        newExitClash(old).map { "\($0) uses one exit node at a time. Choose the same node for every \($0) route in a profile." }
    }

    /// A saved profile may keep an existing clash, including when copied or renamed.
    func newExitClash(_ old: Setup) -> String? {
        let networks: [(String, KeyPath<Route, String?>)] = [("Tailscale", \.tsExit), ("NetBird", \.nbExit)]
        let previous = [old.profile] + old.profiles.map { Optional($0.name) }
        let profiles = [profile] + self.profiles.map { Optional($0.name) }
        for (name, node) in networks where Set(routes.compactMap { $0[keyPath: node] }).count > 1 {
            func exits(_ setup: Setup, _ profile: String?) -> Set<String> {
                var s = setup
                if let profile, profile != s.profile { s.use(profile); s.testing = [] }
                return Set(s.activeRoutes.filter { $0.via == nil }.compactMap { $0[keyPath: node] })
            }
            for profile in profiles {
                let used = exits(self, profile)
                let before = previous.contains(profile) ? [profile] : previous
                if used.count > 1 && !before.contains(where: { used.isSubset(of: exits(old, $0)) }) { return name }
            }
        }
        return nil
    }
}

nonisolated enum ProfileGeneration {
    static func value(_ setup: Setup, accounts: [String: String]) -> String {
        guard let salt = setup.profileSalt, UUID(uuidString: salt) != nil else { return "" }
        struct State: Encodable { var setup: Setup; var accounts: [String: String] }
        let encoder = Setup.localRulesEncoder(trusted: false)
        encoder.outputFormatting = [.sortedKeys]
        encoder.userInfo[Setup.includeProfileSalt] = true
        guard let data = try? encoder.encode(State(setup: setup, accounts: accounts)) else { return "" }
        return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
}

nonisolated struct City: Codable, Hashable, Sendable {
    var id: Int
    var name: String
    var key: String?
}

nonisolated struct Country: Codable, Hashable, Identifiable, Sendable {
    var id: Int
    var name: String
    var code: String
    var serverCount = 0
    var cities: [City] = []
}

/// An id that stays the same when a provider adds or drops places, so saved routes and favourites keep matching.
/// FNV-1a over the lowercased key: stable across launches, unlike Swift's seeded `hashValue`.
nonisolated func stableId(_ key: String) -> Int {
    var h: UInt32 = 2_166_136_261
    for b in key.lowercased().utf8 { h = (h ^ UInt32(b)) &* 16_777_619 }
    return Int(h & 0x7fff_ffff)
}

// MARK: - Decoding with defaults

/// Files written by an older build lack newer fields: every field falls back to its default instead of failing the
/// whole file (which would lose the user's setup).
extension KeyedDecodingContainer {
    nonisolated func callAsFunction<T: Decodable>(_ key: Key, _ fallback: @autoclosure () -> T) -> T {
        ((try? decodeIfPresent(T.self, forKey: key)) ?? nil) ?? fallback()
    }

    /// For what unbraid saves: a field that is missing or can't be read falls back to its default, as above. Read
    /// strictly (`SavedDecoding.strict`), one that is there and can't be read (null where a value is needed included)
    /// fails instead: the store reads that way first, to keep a malformed file as ".bad" before it is saved over.
    nonisolated func saved<T: Decodable>(_ key: Key, _ fallback: @autoclosure () -> T) throws -> T {
        guard SavedDecoding.strict else { return self(key, fallback()) }
        return contains(key) ? try decode(T.self, forKey: key) : fallback()
    }
}

extension KeyedDecodingContainer {
    /// A value that must read when it is there: absent or null is nil, anything else that can't be read throws.
    nonisolated func source<T: Decodable>(_ key: Key) throws -> T? {
        guard contains(key), !(try decodeNil(forKey: key)) else { return nil }
        return try decode(T.self, forKey: key)
    }
}

/// One element of a list read on its own: nil when it can't be read, so the others still are.
nonisolated struct Unreadable<T: Decodable>: Decodable {
    let value: T?
    init(from decoder: Decoder) throws { value = try? T(from: decoder) }
}

/// How what unbraid saves is read (see `KeyedDecodingContainer.saved`).
nonisolated enum SavedDecoding {
    @TaskLocal static var strict = false
    @TaskLocal static var format11DNS = false
}

nonisolated extension Setup {
    private enum DNSRuleKeys: String, CodingKey {
        case dnsRules, via, tailnetDns, tsDns, routes, prefs, beforePrefs, switchedPrefs, before, previous, switched
    }

    private static func checkNetbirdDNSRules(_ setup: KeyedDecodingContainer<CodingKeys>) throws {
        func check(_ fields: KeyedDecodingContainer<DNSRuleKeys>) throws {
            guard var rules = try? fields.nestedUnkeyedContainer(forKey: .dnsRules) else { return }
            while !rules.isAtEnd, let rule = try? rules.superDecoder() {
                if let fields = try? rule.container(keyedBy: DNSRuleKeys.self),
                   let via = try? fields.decode(String.self, forKey: .via), DnsRule.Via(rawValue: via) == nil {
                    throw Newer(format: netbirdFormat)
                }
            }
        }
        func profile(_ fields: KeyedDecodingContainer<DNSRuleKeys>) throws {
            try check(fields)
            if let prefs = try? fields.nestedContainer(keyedBy: DNSRuleKeys.self, forKey: .prefs) { try check(prefs) }
        }
        if let prefs = try? setup.nestedContainer(keyedBy: DNSRuleKeys.self, forKey: .prefs) { try check(prefs) }
        if var profiles = try? setup.nestedUnkeyedContainer(forKey: .profiles) {
            while !profiles.isAtEnd, let saved = try? profiles.superDecoder() {
                if let fields = try? saved.container(keyedBy: DNSRuleKeys.self) { try profile(fields) }
            }
        }
        if let pending = try? setup.nestedContainer(keyedBy: DNSRuleKeys.self, forKey: .pendingSwitch) {
            for key in [DNSRuleKeys.beforePrefs, .switchedPrefs] {
                if let prefs = try? pending.nestedContainer(keyedBy: DNSRuleKeys.self, forKey: key) { try check(prefs) }
            }
            for key in [DNSRuleKeys.before, .previous, .switched] {
                if let fields = try? pending.nestedContainer(keyedBy: DNSRuleKeys.self, forKey: key) { try profile(fields) }
            }
        }
    }

    /// Look for NetBird before a legacy read can discard a damaged route or stop at unsupported DNS policy.
    private static func checkLegacyNetbird(_ setup: KeyedDecodingContainer<CodingKeys>) throws {
        enum Fields: String, CodingKey { case netbird, nbSetupKey, nbPrivateKey, nbExit }
        if let home = try? setup.nestedContainer(keyedBy: Fields.self, forKey: .home),
           (try? home.decode(Bool.self, forKey: .netbird)) == true ||
            [Fields.nbSetupKey, .nbPrivateKey].contains(where: { (try? home.decodeNil(forKey: $0)) == false }) {
            throw Newer(format: netbirdFormat)
        }
        if var routes = try? setup.nestedUnkeyedContainer(forKey: .routes) {
            while !routes.isAtEnd, let route = try? routes.superDecoder() {
                if let fields = try? route.container(keyedBy: Fields.self), (try? fields.decodeNil(forKey: .nbExit)) == false {
                    throw Newer(format: netbirdFormat)
                }
            }
        }
        struct Rule: Decodable { var via: String? }
        func check(_ prefs: KeyedDecodingContainer<DNSRuleKeys>) throws {
            if (try? prefs.decode([Rule].self, forKey: .dnsRules))?.contains(where: { $0.via == DnsRule.Via.netbird.rawValue }) == true {
                throw Newer(format: netbirdFormat)
            }
        }
        if let prefs = try? setup.nestedContainer(keyedBy: DNSRuleKeys.self, forKey: .prefs) { try check(prefs) }
        if let pending = try? setup.nestedContainer(keyedBy: DNSRuleKeys.self, forKey: .pendingSwitch) {
            for key in [DNSRuleKeys.beforePrefs, .switchedPrefs] {
                if let prefs = try? pending.nestedContainer(keyedBy: DNSRuleKeys.self, forKey: key) { try check(prefs) }
            }
        }
    }

    /// Inspect the known policy paths before lenient legacy decoding can discard them.
    private static func checkUnsupportedDNSRules(_ setup: KeyedDecodingContainer<CodingKeys>) throws {
        func requireEmpty(_ container: KeyedDecodingContainer<DNSRuleKeys>, _ key: DNSRuleKeys) throws {
            guard container.contains(key) else { return }
            guard let rules = try? container.nestedUnkeyedContainer(forKey: key), rules.isAtEnd else {
                throw UnsupportedDNSRules()
            }
        }

        func checkPrefs(_ prefs: KeyedDecodingContainer<DNSRuleKeys>) throws {
            try requireEmpty(prefs, .dnsRules)
            if prefs.contains(.tailnetDns), (try? prefs.decode(Bool.self, forKey: .tailnetDns)) != true {
                throw UnsupportedDNSRules()
            }
        }

        if let prefs = try? setup.nestedContainer(keyedBy: DNSRuleKeys.self, forKey: .prefs) {
            try checkPrefs(prefs)
        }
        if let pending = try? setup.nestedContainer(keyedBy: DNSRuleKeys.self, forKey: .pendingSwitch) {
            for key in [DNSRuleKeys.beforePrefs, .switchedPrefs] {
                if let prefs = try? pending.nestedContainer(keyedBy: DNSRuleKeys.self, forKey: key) {
                    try checkPrefs(prefs)
                }
            }
        }
        if let home = try? setup.nestedContainer(keyedBy: DNSRuleKeys.self, forKey: .home),
           home.contains(.tsDns), (try? home.decodeNil(forKey: .tsDns)) != true {
            guard let dns = try? home.nestedContainer(keyedBy: DNSRuleKeys.self, forKey: .tsDns) else {
                throw UnsupportedDNSRules()
            }
            try requireEmpty(dns, .routes)
        }
    }

    nonisolated init(from d: Decoder) throws {
        let c = try d.container(keyedBy: CodingKeys.self)
        let stamp = try? c.decodeIfPresent(Int.self, forKey: .version)
        let trusted = d.userInfo[Self.includeLocalTailscaleName] as? Bool == true
        let localAccount = stamp == Self.localAccountFormat && trusted
        let largeSites = stamp == Self.largeSitesFormat
        let netbird = (stamp == Self.netbirdFormat || largeSites) && (d.userInfo[Self.readNetbird] as? Bool ?? Self.netbirdSupported)
        let readsDNS = localAccount || netbird || (stamp == Self.localRulesFormat || largeSites) && Self.localRules(d.userInfo)
        // Reject a newer file before reading any part of its setup.
        if !readsDNS, !largeSites, let stamp, stamp > Self.format { throw Newer(format: stamp) }
        if netbird { try Self.checkNetbirdDNSRules(c) }
        else { try Self.checkLegacyNetbird(c) }

        var localName: String?
        if d.userInfo[Self.includeLocalTailscaleName] as? Bool == true,
           let saved = try? c.decodeIfPresent(String.self, forKey: .localTailscaleName),
           let name = TsLogin.deviceName(saved), name != "unbraid" { localName = name }

        if readsDNS || largeSites {
            if !readsDNS { try Self.checkUnsupportedDNSRules(c) }
            do {
                self = try SavedDecoding.$strict.withValue(true) {
                    try SavedDecoding.$format11DNS.withValue(readsDNS) {
                        try Setup(saved: c, localName: localName, requiresDNS: !netbird && !largeSites)
                    }
                }
            } catch {
                if localAccount { throw Newer(format: Self.localAccountFormat) }
                if netbird || largeSites { throw error }
                throw UnsupportedDNSRules()
            }
            if localAccount || (netbird || largeSites) && home.tsAccount != nil {
                guard home.tsAccount.map(ConfigVet.validAccount) == true else {
                    throw Newer(format: stamp ?? Self.localAccountFormat)
                }
            }
        } else {
            try Self.checkUnsupportedDNSRules(c)
            self = try Setup(saved: c, localName: localName)
        }
    }

    private init(saved c: KeyedDecodingContainer<CodingKeys>, localName: String?, requiresDNS: Bool = false) throws {
        let s = Setup()
        // Read leniently, a route that can't be read is left out on its own, not the whole list (see `Route.init`).
        if SavedDecoding.strict || !c.contains(.routes) { routes = try c.saved(.routes, s.routes) }
        else { routes = (try? c.decode([Unreadable<Route>].self, forKey: .routes))?.compactMap(\.value) ?? s.routes }
        defaultRoute = try c.saved(.defaultRoute, s.defaultRoute); apps = try c.saved(.apps, s.apps)
        sites = Self.readable(try c.saved(.sites, [:]))
        profiles = try c.saved(.profiles, []); profile = try c.saved(.profile, nil); pendingSwitch = try c.saved(.pendingSwitch, nil)
        profileSalt = try c.saved(.profileSalt, nil); pristine = (try? c.decodeIfPresent(Bool.self, forKey: .pristine)) ?? false
        favorites = try c.saved(.favorites, s.favorites); home = try c.saved(.home, s.home); prefs = try c.saved(.prefs, s.prefs); servers = try c.saved(.servers, s.servers)
        // Earlier format-11 writers could stamp a setup solely because it held an empty report.
        if requiresDNS, home.tsAccount == nil, localName == nil, home.tsDns == nil, !holdsFormat11DNS { throw UnsupportedDNSRules() }
        home.tsDns = home.tsDns?.withRoutes
        localTailscaleName = localName
        opts = Self.normalizedDisguise(try c.saved(.opts, [:]))
        if !c.contains(.opts) {
            opts["nord"] = ["protect": prefs.threatProtection ? "on" : "off"]
            for i in routes.indices where !routes[i].imported {
                if routes[i].loc.provider == "nord" || (routes[i].loc.provider != "pia" && routes[i].filter == false) { routes[i].filter = nil }
            }
        }
        struct Saved: Decodable { var killSwitchHome: Bool? }
        // Saved before Block required the kill switch: blocked apps were kept off the home network, so they keep that.
        if apps.values.contains(BLOCK), (try? c.decode(Saved.self, forKey: .prefs))?.killSwitchHome == nil {
            prefs.killLevel = .home
        }
        // An app on a route that is gone (one left out above, or lost in a downgrade) is blocked, not sent wherever the
        // default goes: that is visible in the list, and the user moves it to a route they choose.
        let known = Set(routes.map(\.id))
        for (app, route) in apps where route != DIRECT && route != BLOCK && !known.contains(route) { apps[app] = BLOCK; blockedForLostRoute += 1 }
        // A website on a route that is gone is blocked as well: left out, it would follow its app's route.
        func sitesBlockingLost(_ sites: [String: String]) -> [String: String] { sites.mapValues { $0 == DIRECT || $0 == BLOCK || known.contains($0) ? $0 : BLOCK } }
        sites = sitesBlockingLost(sites)
        // The same for each saved profile, before `repairProfiles` would let such an app follow that profile's default.
        // (A profile whose own default names no route is still repaired to the first route.)
        for i in profiles.indices {
            for (app, route) in profiles[i].apps where route != DIRECT && route != BLOCK && !known.contains(route) { profiles[i].apps[app] = BLOCK }
            profiles[i].sites = sitesBlockingLost(profiles[i].sites)
        }
        // And for the selections a pending profile switch keeps to roll back to.
        func blockingLost(_ profile: Profile?) -> Profile? {
            guard var p = profile else { return nil }
            for (app, route) in p.apps where route != DIRECT && route != BLOCK && !known.contains(route) { p.apps[app] = BLOCK }
            p.sites = sitesBlockingLost(p.sites)
            return p
        }
        if var pending = pendingSwitch {
            pending.before = blockingLost(pending.before)
            pending.previous = blockingLost(pending.previous)
            pendingSwitch = pending
        }
        repairProfiles()
        requireKillSwitchForBlocks()
    }

    /// Websites as a saved setup may hold them: addresses written as `Sites.clean` writes them. Anything else (a file
    /// edited by hand, or damaged) is left out: the compiler writes these names into rules. The app lets a profile hold
    /// `Sites.max`; what is read may hold more (a pause's record keeps what ran and adds the blocks made since), up to a
    /// bound that keeps the rules small. Past it blocks are kept first: a rule left out sends its website on with its app.
    static func readable(_ saved: [String: String]) -> [String: String] {
        let clean = saved.filter { Sites.isClean($0.key) }
        guard clean.count > Sites.readMax else { return clean }
        let kept = clean.sorted { ($0.value == BLOCK ? 0 : 1, $0.key) < ($1.value == BLOCK ? 0 : 1, $1.key) }.prefix(Sites.readMax)
        return Dictionary(uniqueKeysWithValues: kept.map { ($0.key, $0.value) })
    }

    /// The home network bypasses the tunnel: as the prefs say, and never while an app is blocked, whatever they say (the
    /// block must cover it too; Store.update keeps the kill switch on then anyway).
    var lanBypassesTunnel: Bool { prefs.lanBypassesTunnel && !apps.values.contains(BLOCK) }

    /// Block needs the kill switch (an app could otherwise bind to Wi-Fi itself and get round the tunnel): any blocked
    /// app turns it on at the Internet level, in the same change, so no block ever runs without it.
    mutating func requireKillSwitchForBlocks() {
        if apps.values.contains(BLOCK), prefs.killLevel == .off { prefs.killLevel = .internet }
    }
}

nonisolated extension Prefs {
    enum CodingKeys: String, CodingKey {
        case threatProtection, customDns, filter, lan, directPing, stats, testAllRoutes, killSwitch, killSwitchHome, alwaysOn, dnsRules, tailnetDns, netbirdDns
    }

    func encode(to encoder: Encoder) throws {
        if holdsFormat11DNS, !Setup.localRules(encoder.userInfo) || !DnsRules.validStored(dnsRules) { throw Setup.UnsupportedDNSRules() }
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(threatProtection, forKey: .threatProtection)
        try c.encode(customDns, forKey: .customDns)
        try c.encode(filter, forKey: .filter)
        try c.encode(lan, forKey: .lan)
        if directPing { try c.encode(true, forKey: .directPing) }
        try c.encode(stats, forKey: .stats)
        try c.encode(testAllRoutes, forKey: .testAllRoutes)
        try c.encode(killSwitch, forKey: .killSwitch)
        try c.encode(killSwitchHome, forKey: .killSwitchHome)
        try c.encode(alwaysOn, forKey: .alwaysOn)
        if !dnsRules.isEmpty { try c.encode(dnsRules, forKey: .dnsRules) }
        if !tailnetDns { try c.encode(false, forKey: .tailnetDns) }
        if !netbirdDns { try c.encode(false, forKey: .netbirdDns) }
    }

    nonisolated init(from d: Decoder) throws {
        let c = try d.container(keyedBy: CodingKeys.self)
        let p = Prefs()
        threatProtection = try c.saved(.threatProtection, p.threatProtection); customDns = try c.saved(.customDns, p.customDns); lan = try c.saved(.lan, p.lan)
        directPing = try c.saved(.directPing, p.directPing)
        testAllRoutes = try c.saved(.testAllRoutes, p.testAllRoutes)
        filter = try c.saved(.filter, customDns.first.map { Filter(id: "own", value: $0, routes: true) } ?? Filter())
        if !c.contains(.filter), !customDns.isEmpty { customDns = [] }
        // Protection that is there but can't be read stays on: falling back to off would open what the user closed.
        func safer(_ key: CodingKeys, _ fallback: Bool) throws -> Bool {
            guard !SavedDecoding.strict else { return try c.saved(key, fallback) }
            guard c.contains(key) else { return fallback }
            return (try? c.decode(Bool.self, forKey: key)) ?? true
        }
        stats = try c.saved(.stats, p.stats); killSwitch = try safer(.killSwitch, p.killSwitch); alwaysOn = try safer(.alwaysOn, p.alwaysOn)
        killSwitchHome = try c.saved(.killSwitchHome, p.killSwitchHome)
        if c.contains(.tailnetDns) {
            tailnetDns = try c.decode(Bool.self, forKey: .tailnetDns)
            if !tailnetDns, !SavedDecoding.format11DNS { throw Setup.UnsupportedDNSRules() }
        }
        netbirdDns = try c.saved(.netbirdDns, true)
        // Without format 11, the only allowed rules list is empty.
        guard c.contains(.dnsRules) else { return }
        if SavedDecoding.format11DNS {
            let rules = try c.decode([DnsRule].self, forKey: .dnsRules)
            guard DnsRules.validStored(rules) else { throw Setup.UnsupportedDNSRules() }
            dnsRules = rules
        } else {
            guard let rules = try? c.nestedUnkeyedContainer(forKey: .dnsRules), rules.isAtEnd else { throw Setup.UnsupportedDNSRules() }
        }
    }
}

/// The kill switch's reach. Off: macOS may send traffic outside the tunnel while it is down or reconnecting. Internet:
/// nothing leaves outside it, but the home network (the Wi-Fi's own subnet) is reached directly, by every app. Home:
/// the home network enters the tunnel as well, so blocked apps can't reach it either.
nonisolated enum KillLevel: String, CaseIterable, Sendable {
    case off, internet, home
}

nonisolated extension Prefs {
    var killLevel: KillLevel {
        get { !killSwitch ? .off : killSwitchHome ? .home : .internet }
        set { killSwitch = newValue != .off; killSwitchHome = newValue == .home }
    }

    /// The home network bypasses the tunnel (excludeLocalNetworks) only with the kill switch off: with it on, macOS drops
    /// local traffic kept outside the tunnel (measured on macOS 27, 2026-10-21), so it enters and the engine sends it
    /// direct.
    var lanBypassesTunnel: Bool { lan && killLevel == .off }
    /// Blocked apps keep the home network at the kill switch's Internet level; never its resolvers or a remote home.
    var blockedAppsReachLAN: Bool { lan && killLevel == .internet }
}

nonisolated extension WgPeer {
    nonisolated init(from d: Decoder) throws {
        try self.init(from: d, linked: false)
    }

    nonisolated init(from d: Decoder, linked: Bool) throws {
        let c = try d.container(keyedBy: CodingKeys.self)
        name = try c.decode(String.self, forKey: .name)
        privateKey = try c.decode(String.self, forKey: .privateKey)
        address = try c.decode([String].self, forKey: .address)
        publicKey = try c.decode(String.self, forKey: .publicKey)
        presharedKey = try c.saved(.presharedKey, nil)
        endpoint = try c.decode(String.self, forKey: .endpoint)
        allowedIps = try c.decode([String].self, forKey: .allowedIps)
        dns = try c.saved(.dns, []); mtu = try c.saved(.mtu, 1420); keepalive = try c.saved(.keepalive, nil)
        // Provider disguise metadata belongs to picked links. Plain WireGuard configs use the default decoder.
        if linked {
            vmess = try c.saved(.vmess, nil)
            disguise = try c.saved(.disguise, nil)
            ss = try c.saved(.ss, nil)
        }
        hopPort = try c.saved(.hopPort, nil); hopEntry = try c.saved(.hopEntry, nil)
    }
}

nonisolated extension Home {
    nonisolated init(from d: Decoder) throws {
        let c = try d.container(keyedBy: CodingKeys.self)
        if d.userInfo[Setup.includeLocalTailscaleName] as? Bool == true { tsAccount = try c.decodeIfPresent(String.self, forKey: .tsAccount) }
        tailscale = try c.saved(.tailscale, false); tsAuthKey = try c.saved(.tsAuthKey, nil); tsControlUrl = try c.saved(.tsControlUrl, nil)
        tsSuffix = try c.saved(.tsSuffix, nil); tsSuffixConfirmed = try c.saved(.tsSuffixConfirmed, false); tsEnrolled = try c.saved(.tsEnrolled, nil)
        tsMethod = try? c.decodeIfPresent(TsLogin.Method.self, forKey: .tsMethod)
        subnets = try c.saved(.subnets, []); wg = try c.saved(.wg, nil); pauseOnWifi = try c.saved(.pauseOnWifi, nil)
        if SavedDecoding.format11DNS { tsDns = try c.decodeIfPresent(TsDns.self, forKey: .tsDns) }
        netbird = try c.saved(.netbird, false); nbManagementUrl = try c.saved(.nbManagementUrl, nil)
        nbSetupKey = try c.saved(.nbSetupKey, nil); nbNew = try c.saved(.nbNew, false)
        nbPrivateKey = try c.saved(.nbPrivateKey, nil); nbBrowserSignIn = try c.saved(.nbBrowserSignIn, nil)
        nbHost = try c.saved(.nbHost, nil); nbSuffixAllowed = try c.saved(.nbSuffixAllowed, nil)
        nbDns = try c.saved(.nbDns, []); nbRefused = try c.saved(.nbRefused, false); nbFilter = try c.saved(.nbFilter, nil)
    }
}

nonisolated extension Route {
    nonisolated init(from d: Decoder) throws {
        let c = try d.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        // A server source that is there but can't be read fails the route: without it the route would silently turn into
        // the provider route that `loc` defaults to. The setup then leaves this route out (see `Unreadable`).
        loc = try c.saved(.loc, Location()); wg = try c.source(.wg); ovpn = try c.source(.ovpn); ss = try c.source(.ss); socks5 = try c.source(.socks5)
        tsExit = try c.source(.tsExit); nbExit = try c.source(.nbExit); nbName = try c.saved(.nbName, nil)
        tsName = try c.saved(.tsName, nil); hue = try c.saved(.hue, 0); filter = try c.saved(.filter, nil); own = try c.saved(.own, nil)
        // As `rename` keeps it: trimmed, 40 characters at most, empty is none (a hand-edited or foreign backup).
        customName = (try c.saved(.customName, nil) as String?).map(Manual.cleanName)
            .flatMap { $0.isEmpty ? nil : $0 }
        checkInternet = try c.saved(.checkInternet, nil); keyless = try c.saved(.keyless, false)
        via = try c.saved(.via, nil); viaNative = try c.saved(.viaNative, false)
    }

    /// The keys the synthesized encoding wrote, in the same cases, and newer keys only when set: a setup without them is
    /// written byte for byte as before, so its revisions don't change.
    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(id, forKey: .id); try c.encode(loc, forKey: .loc)
        try c.encodeIfPresent(wg, forKey: .wg); try c.encodeIfPresent(ovpn, forKey: .ovpn); try c.encodeIfPresent(ss, forKey: .ss)
        try c.encodeIfPresent(socks5, forKey: .socks5)
        try c.encodeIfPresent(tsExit, forKey: .tsExit); try c.encodeIfPresent(tsName, forKey: .tsName); try c.encode(hue, forKey: .hue)
        try c.encodeIfPresent(nbExit, forKey: .nbExit); try c.encodeIfPresent(nbName, forKey: .nbName)
        try c.encodeIfPresent(customName, forKey: .customName)
        try c.encodeIfPresent(filter, forKey: .filter); try c.encodeIfPresent(own, forKey: .own)
        try c.encodeIfPresent(checkInternet, forKey: .checkInternet)
        if keyless { try c.encode(true, forKey: .keyless) }
        try c.encodeIfPresent(via, forKey: .via)
        if viaNative { try c.encode(true, forKey: .viaNative) }
    }
}

nonisolated extension OwnServer {
    nonisolated init(from d: Decoder) throws {
        let c = try d.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        wg = try c.decodeIfPresent(WgPeer.self, forKey: .wg); ovpn = try c.decodeIfPresent(OvpnProfile.self, forKey: .ovpn)
        ss = try c.decodeIfPresent(SsProfile.self, forKey: .ss); keyless = try c.saved(.keyless, false)
    }

    /// As the synthesized encoding wrote it, with `keyless` only when set (see `Route.encode`).
    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(id, forKey: .id)
        try c.encodeIfPresent(wg, forKey: .wg); try c.encodeIfPresent(ovpn, forKey: .ovpn); try c.encodeIfPresent(ss, forKey: .ss)
        if keyless { try c.encode(true, forKey: .keyless) }
    }
}

nonisolated extension Setup {
    static let maxProfiles = 20
    static let profileNameLimit = 12
    private static let forbiddenProfileCharacters = CharacterSet.controlCharacters.union(CharacterSet(charactersIn: "\u{200E}\u{200F}\u{202A}\u{202B}\u{202C}\u{202D}\u{202E}\u{2066}\u{2067}\u{2068}\u{2069}\u{061C}\u{2028}\u{2029}"))

    func profileName(_ raw: String, except: String? = nil) -> String? {
        let name = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty, name.count <= Self.profileNameLimit,
              name.unicodeScalars.allSatisfy({ $0.value == 0x200D || !Self.forbiddenProfileCharacters.contains($0) }),
              !profiles.contains(where: { $0.name != except && $0.name.compare(name, options: [.caseInsensitive]) == .orderedSame }) else { return nil }
        return name
    }

    var saved: [Profile] {
        profiles.map { $0.name == profile ? Profile(name: $0.name, defaultRoute: defaultRoute, apps: apps, sites: sites) : $0 }
    }

    mutating func use(_ name: String) {
        guard name != profile, let target = profiles.first(where: { $0.name == name }) else { return }
        profiles = saved; profile = target.name; defaultRoute = target.defaultRoute; apps = target.apps; sites = target.sites
        requireKillSwitchForBlocks()
    }

    @discardableResult
    mutating func beginProfileSwitch(_ name: String, id: UUID, running: Setup?, engine: String?) -> Bool {
        guard name != profile, profiles.contains(where: { $0.name == name }) else { return false }
        let before = Profile(name: profile ?? "", defaultRoute: defaultRoute, apps: apps, sites: sites), beforePrefs = prefs
        use(name)
        pendingSwitch = ProfileSwitch(id: id, target: name, from: before.name.isEmpty ? nil : before.name, when: .now,
            switched: Profile(name: name, defaultRoute: defaultRoute, apps: apps, sites: sites),
            previous: running.map { Profile(name: $0.profile ?? "", defaultRoute: $0.defaultRoute, apps: $0.apps, sites: $0.sites) },
            previousEngine: engine, before: before, beforePrefs: beforePrefs, switchedPrefs: prefs)
        return true
    }

    mutating func saveAs(_ raw: String) {
        guard profiles.count < Self.maxProfiles, let name = profileName(raw) else { return }
        profiles = saved + [Profile(name: name, defaultRoute: defaultRoute, apps: apps, sites: sites)]; profile = name
    }

    mutating func rename(_ old: String, _ raw: String) {
        guard let index = profiles.firstIndex(where: { $0.name == old }), let name = profileName(raw, except: old) else { return }
        profiles[index].name = name
        if profile == old { profile = name }
    }

    mutating func forget(_ name: String) {
        profiles.removeAll { $0.name == name }
        if profile == name { profile = nil }
    }

    mutating func move(_ name: String, by offset: Int) {
        guard let index = profiles.firstIndex(where: { $0.name == name }) else { return }
        let destination = max(0, min(profiles.count - 1, index + offset))
        profiles.insert(profiles.remove(at: index), at: destination)
    }

    mutating func tidyProfiles() {
        let valid = Set(routes.map(\.id) + [DIRECT, BLOCK])
        for index in profiles.indices {
            if !valid.contains(profiles[index].defaultRoute) { profiles[index].defaultRoute = routes.first?.id ?? DIRECT }
            profiles[index].apps = profiles[index].apps.filter { valid.contains($0.value) }
            profiles[index].sites = profiles[index].sites.filter { valid.contains($0.value) }
        }
    }

    mutating func repairProfiles() {
        let raw = profiles
        profiles = []
        for var p in raw {
            guard profiles.count < Self.maxProfiles, let name = profileName(p.name) else { continue }
            p.name = name; profiles.append(p)
        }
        if !profiles.contains(where: { $0.name == profile }) { profile = nil }
        tidyProfiles()
    }

    mutating func back(to ran: Setup, after switched: Setup? = nil) {
        if let switched {
            let currentDefault = defaultRoute, currentApps = apps, currentSites = sites, currentProfile = profile
            let currentPrefs = prefs
            back(to: ran)
            if currentDefault != switched.defaultRoute { defaultRoute = currentDefault }
            for key in Set(currentApps.keys).union(switched.apps.keys) where currentApps[key] != switched.apps[key] {
                apps[key] = currentApps[key]
            }
            for key in Set(currentSites.keys).union(switched.sites.keys) where currentSites[key] != switched.sites[key] {
                sites[key] = currentSites[key]
            }
            if currentProfile != switched.profile { profile = currentProfile }
            if defaultRoute != ran.defaultRoute || apps != ran.apps || sites != ran.sites { profile = nil }
            if currentPrefs.killLevel != switched.prefs.killLevel || currentPrefs.killSwitchHome != switched.prefs.killSwitchHome {
                prefs.killSwitch = currentPrefs.killSwitch
                prefs.killSwitchHome = currentPrefs.killSwitchHome
            }
            requireKillSwitchForBlocks()
            return
        }
        let valid = Set(routes.map(\.id) + [DIRECT, BLOCK])
        let same = profiles.first { $0.name == ran.profile && $0.defaultRoute == ran.defaultRoute && $0.apps == ran.apps && $0.sites == ran.sites }
        profiles = saved
        profile = same?.name
        defaultRoute = valid.contains(ran.defaultRoute) ? ran.defaultRoute : (routes.first?.id ?? DIRECT)
        // An app whose route is gone is blocked, as at load, not left out (it would follow the default).
        apps = ran.apps.mapValues { valid.contains($0) ? $0 : BLOCK }
        sites = ran.sites.mapValues { valid.contains($0) ? $0 : BLOCK }
        prefs.killSwitch = ran.prefs.killSwitch
        prefs.killSwitchHome = ran.prefs.killSwitchHome
        requireKillSwitchForBlocks()
    }
}

nonisolated extension Profile {
    init(from d: Decoder) throws {
        let c = try d.container(keyedBy: CodingKeys.self)
        name = try c.saved(.name, "")
        defaultRoute = try c.saved(.defaultRoute, DIRECT)
        apps = try c.saved(.apps, [:])
        sites = Setup.readable(try c.saved(.sites, [:]))
    }
}
