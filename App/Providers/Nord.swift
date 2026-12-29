import Foundation

/// NordVPN: NordLynx (WireGuard), or OpenVPN UDP/TCP, required for Double VPN and Onion over VPN.
nonisolated struct Nord: Provider {
    struct Account: Codable, Sendable {
        var token: String
        var key: String
        var user = ""
        var pass = ""

        init(token: String, key: String, user: String = "", pass: String = "") { (self.token, self.key, self.user, self.pass) = (token, key, user, pass) }
        init(from d: Decoder) throws {
            let c = try d.container(keyedBy: CodingKeys.self)
            self.init(token: try c.decode(String.self, forKey: .token), key: try c.decode(String.self, forKey: .key), user: c(.user, ""), pass: c(.pass, ""))
        }
    }

    /// Groups only served over OpenVPN.
    static let openVpnOnly: Set = ["legacy_double_vpn", "legacy_onion_over_vpn"]
    static let dedicatedIp = "legacy_dedicated_ip"

    struct EmptyRecommendations: LocalizedError {
        let place: String
        var errorDescription: String? { "No NordVPN server for \(place)" }
    }

    let id = "nord"
    let name = "NordVPN"
    let fields = [Field(key: "token", label: "Access token", hint: "Paste token")]
    let help = "Nord Account → NordVPN → Manual setup → Generate new token."
    /// Every NordVPN server carries its load, and the recommendations come lowest load first.
    let hasLoad = true
    let oneKey = true

    @concurrent func signIn(_ input: [String: String]) async throws -> String {
        let t = (input["token"] ?? "").filter { !$0.isWhitespace }
        guard t.wholeMatch(of: /[A-Za-z0-9]{32,128}/) != nil else { throw Fail("That doesn't look like a NordVPN token") }
        let c = try await NordApi.credentials(t)
        return JSON.encode(Account(token: t, key: c.key, user: c.user, pass: c.pass))
    }

    var protocols: [ProtocolChoice] {
        [ProtocolChoice(key: nil, label: "NordLynx", note: "Fastest. Built on WireGuard"),
         ProtocolChoice(key: "openvpn_udp", label: "OpenVPN UDP", note: "Wider compatibility"),
         ProtocolChoice(key: "openvpn_tcp", label: "OpenVPN TCP", note: "For networks that block VPNs. Much slower than the others")]
    }

    static func account(_ blob: String) throws -> Account { try JSON.decode(Account.self, Data(blob.utf8), "the account store") }

    @concurrent func countries(_ account: String) async throws -> [Country] { try await NordApi.countries().sorted { $0.name < $1.name } }

    static func tech(_ loc: Location) -> String {
        if let g = loc.group, openVpnOnly.contains(g) { return loc.proto.flatMap { $0.hasPrefix("openvpn") ? $0 : nil } ?? "openvpn_udp" }
        return loc.proto ?? "wireguard_udp"
    }

    @concurrent func connect(_ loc: Location, _ account: String) async throws -> Link {
        let a = try Self.account(account)
        let tech = Self.tech(loc)
        let sv: Server
        if let p = loc.pinned { sv = try await pinned(p, loc, tech, a) } else if loc.group == Self.dedicatedIp {
            guard let s = try await dedicated(a, loc, tech).first else { throw Self.dedicatedUnavailable(loc) }
            sv = s
        } else {
            // One of the three least loaded, not always the first: Nord gives an account one WireGuard key for every
            // device, and two devices with one key on one server knock each other off. Every device at the same
            // place (and Nord's own apps) is told the same first choice.
            guard let s = try await recommend(loc, 3, tech).randomElement() else {
                if let g = loc.group, g != "legacy_standard" { throw Unsupported("No NordVPN server for \(loc.label) in this group. Choose another location") }
                throw EmptyRecommendations(place: loc.label)
            }
            sv = s
        }
        guard Catalog.Entry.publicIPv4(sv.ip) else { throw Fail("\(sv.name) can't be reached right now") }
        if tech == "wireguard_udp" { return .wg(sv, Self.peer(sv, a.key)) }
        // OpenVPN: Nord publishes one profile per server; the login is the account's service credentials.
        var (user, pass) = (a.user, a.pass)
        if user.isEmpty { let c = try await NordApi.credentials(a.token); (user, pass) = (c.user, c.pass) }
        let proto = String(tech.dropFirst("openvpn_".count))
        guard sv.host.wholeMatch(of: /[a-z0-9-]+\.nordvpn\.com/) != nil else { throw Fail("Unexpected server name") }
        let data = try await Http.get("https://downloads.nordcdn.com/configs/files/ovpn_\(proto)/servers/\(sv.host).\(proto).ovpn")
        return .ovpn(sv, try Self.profile(String(decoding: data, as: UTF8.self), sv, user: user, pass: pass))
    }

    /// The downloaded profile, parsed. The tunnel dials whatever `remote` lines it holds, so each must be a public
    /// address, as every other path requires of its endpoint; a host name, private or loopback address is refused.
    static func profile(_ text: String, _ sv: Server, user: String, pass: String) throws -> OvpnProfile {
        let parsed = try Manual.parseOvpn(withLegacyCiphers(text), name: sv.name, username: user, password: pass)
        // Read from what the parser made of it, not from the text: the parser accepts spellings a text scan would miss.
        let endpoint = try Manual.ovpnEndpoint("check", parsed)
        let hosts = endpoint["servers"]?.list?.compactMap { $0["server"]?.str } ?? endpoint["server"]?.str.map { [$0] } ?? []
        guard !hosts.isEmpty, hosts.allSatisfy(Catalog.Entry.publicIPv4) else { throw Fail("\(sv.name) can't be reached right now") }
        return parsed
    }

    /// Servers by Nord's name for them; tests replace it.
    var lookup: (@Sendable (_ name: String, _ tech: String) async throws -> [Server])?
    var recommend: @Sendable (Location, Int, String) async throws -> [Server] = { try await NordApi.recommend($0, limit: $1, tech: $2) }
    var inPlace: (@Sendable (_ loc: Location, _ p: Server, _ tech: String, _ group: String) async throws -> NordApi.Place)?
    var dedicatedApi: @Sendable (_ token: String, _ tech: String) async throws -> NordApi.Dedicated = { try await NordApi.dedicated($0, $1) }

    private func pinned(_ p: Server, _ loc: Location, _ tech: String, _ a: Account) async throws -> Server {
        let group = loc.group ?? "legacy_standard"
        if let lookup, group == "legacy_standard" {
            return try Self.current(try await Catalog.unlessOutage { try await lookup(p.name, tech) }, p)
        }
        let place: NordApi.Place?
        var missingAssignment = false
        do {
            if group == Self.dedicatedIp {
                let d = try await dedicatedApi(a.token, tech)
                place = NordApi.Place(servers: d.servers, named: d.named)
                missingAssignment = d.missingAssignment
            } else if let inPlace {
                place = try await inPlace(loc, p, tech, group)
            } else {
                var checked = loc
                if checked.countryId == nil {
                    checked.countryCode = loc.countryCode ?? p.country.nilIfEmpty
                    if let code = checked.countryCode { checked.countryId = await Self.countryOf(code) }
                }
                place = try await NordApi.inPlace(checked, tech: tech, group: group)
            }
        } catch let e as AuthError { throw e }
        catch is CancellationError { throw CancellationError() }
        catch let e as Catalog.Damaged { throw e }
        catch {
            if Self.needsGroupCheck(loc) { throw Fail("Can't check \(p.name) in this server group. Try again later") }
            place = nil
        }
        let sv = try Self.refreshed(place, p, missingAssignment: missingAssignment)
        if group == Self.dedicatedIp, !Self.matchesDedicated(loc, sv) { throw Self.dedicatedUnavailable(loc) }
        return sv
    }

    private static func countryOf(_ code: String) async -> Int? {
        (try? await NordApi.countries())?.first { $0.code.caseInsensitiveCompare(code) == .orderedSame }?.id
    }

    /// A pinned server as Nord lists it now; as saved when the list can't be read.
    static func refreshed(_ place: NordApi.Place?, _ p: Server, missingAssignment: Bool = false) throws -> Server {
        guard let place else { return p }
        if let s = place.servers.first(where: { $0.host.caseInsensitiveCompare(p.host) == .orderedSame }) { return s }
        if place.named.contains(where: { $0.caseInsensitiveCompare(p.host) == .orderedSame }) {
            throw Fail("NordVPN sent details for \(p.name) this Mac can't use. Try again later.")
        }
        if missingAssignment { throw Fail("Can't check \(p.name) in this server group. Try again later") }
        throw Catalog.Gone(provider: "NordVPN", server: p.name, group: true)
    }

    /// A pinned server as Nord lists it now (address and key), matched by host name among the servers with its name;
    /// nil (the API can't be reached) = the saved values. Gone only on evidence: no server by that name at all, or the
    /// name now on another host (renamed by Nord: pick it again). An answer of other servers only means Nord ignored the
    /// name filter (it silently ignores filters it doesn't know): no evidence, so the saved values.
    static func current(_ found: [Server]?, _ p: Server) throws -> Server {
        guard let found else { return p }
        if let s = found.first(where: { $0.host.caseInsensitiveCompare(p.host) == .orderedSame }) { return s }
        if found.isEmpty || found.contains(where: { $0.name.caseInsensitiveCompare(p.name) == .orderedSame }) {
            throw Catalog.Gone(provider: "NordVPN", server: p.name)
        }
        return p
    }

    /// Standard and P2P pins can use the saved server directly. Other groups need a checked tunnel.
    static func needsGroupCheck(_ loc: Location) -> Bool {
        loc.provider == "nord" && loc.pinned != nil && loc.group != nil && loc.group != "legacy_standard" && loc.group != "legacy_p2p"
    }

    struct GroupKey: Hashable, Sendable {
        var group: String
        var tech: String
    }

    struct PickerLookup: Hashable {
        let key: GroupKey
        let retry: Int
        let account: String?

        init(_ key: GroupKey, retry: Int, account: String?) {
            self.key = key
            self.retry = retry
            self.account = key.group == Nord.dedicatedIp ? account : nil
        }
    }

    static func pickerOpening(_ location: Location) -> Location {
        guard location.provider == "nord" else { return location }
        var l = location
        if l.group == "legacy_standard" { l.group = nil }
        if l.proto == "wireguard_udp" { l.proto = nil }
        return l
    }

    static func pickerSelection(_ location: Location, group: String?) -> Location? {
        location.group == group ? location : nil
    }

    static func pickerToSave(_ location: Location) -> Location {
        var l = location
        // A restored pin has no address yet. The server list supplies its address and key when connecting.
        if l.provider == "nord", l.proto == nil, let p = l.pinned, !p.ip.isEmpty, p.publicKey.isEmpty { l.pinned = nil }
        return l
    }

    /// A specialty group's cities and servers depend on the protocol used to connect.
    static func groupKey(_ group: String, protocol proto: String?) -> GroupKey {
        GroupKey(group: group, tech: tech(Location(group: group, proto: proto)))
    }

    static func matchesNordGroup(_ saved: Location, _ group: String?, _ places: NordApi.GroupPlaces?) -> Bool {
        if saved.provider != "nord" { return true }
        if group == nil { return saved.pinned == nil || saved.group == nil || saved.group == "legacy_standard" }
        guard let places else { return false }
        if let pin = saved.pinned {
            return (saved.group == nil || saved.group == group) && places.hosts.contains(pin.host)
        }
        guard let code = saved.countryCode else { return true }
        guard let cities = places.cities[code] else { return false }
        return saved.city.map { cities.contains($0) } ?? true
    }

    /// A P2P pin can connect from saved details. Older stars need a saved P2P route to identify the group.
    static func savedP2pPins(_ s: Setup, protocol proto: String?) -> [Location] {
        let hosts = Set(s.routes.filter { !$0.imported && $0.loc.provider == "nord" && $0.loc.group == "legacy_p2p" }
            .compactMap { $0.loc.pinned?.host })
        var seen = Set<Location>()
        return s.favorites.filter { f in
            guard let pin = f.pinned, !pin.host.isEmpty else { return false }
            return f.provider == "nord" && (f.group == "legacy_p2p" || (f.group == nil && hosts.contains(pin.host)))
                && Catalog.Entry.publicIPv4(pin.ip) && (proto?.hasPrefix("openvpn") == true || validWgKey(pin.publicKey))
        }.filter { seen.insert($0.favKey).inserted }
    }

    static func matchesDedicated(_ loc: Location, _ server: Server) -> Bool {
        (loc.countryCode.map { server.country.caseInsensitiveCompare($0) == .orderedSame } ?? true)
            && (loc.city.map { server.city.caseInsensitiveCompare($0) == .orderedSame } ?? true)
    }

    static func dedicatedUnavailable(_ loc: Location) -> Unsupported {
        var l = loc
        l.pinned = nil
        return Unsupported("No Dedicated IP for \(l.label) on this account. Choose another location")
    }

    /// Dedicated IP locations also depend on the account.
    static func dedicatedPlaces(_ blob: String, protocol proto: String?,
                                dedicated: @Sendable (_ token: String, _ tech: String) async throws -> NordApi.Dedicated = { try await NordApi.dedicated($0, $1) }) async throws -> NordApi.GroupPlaces {
        let mine = try await dedicated(account(blob).token, tech(Location(group: dedicatedIp, proto: proto))).servers
        var cities: [String: Set<String>] = [:]
        for s in mine { cities[s.country, default: []].insert(s.city) }
        return NordApi.GroupPlaces(cities: cities, hosts: Set(mine.map(\.host)))
    }

    /// The servers of the account's own Dedicated IP, narrowed to `loc`'s country and city; an account without one is told so,
    /// and one whose Dedicated IP this build can't use is told that instead (it would otherwise be asked to buy what it
    /// already owns, the same way every time).
    private func dedicated(_ a: Account, _ loc: Location, _ tech: String) async throws -> [Server] {
        let mine = try await dedicatedApi(a.token, tech)
        if mine.unusable { throw Fail("NordVPN sent details for your Dedicated IP this Mac can't use. Try again later, or pick another server group.") }
        if mine.servers.isEmpty { throw Unsupported("This NordVPN account has no Dedicated IP. Add one in your Nord Account, or pick another server group.") }
        return mine.servers.filter { Self.matchesDedicated(loc, $0) }
    }

    @concurrent func servers(_ loc: Location, _ account: String, limit: Int) async throws -> [Server] {
        if loc.group == Self.dedicatedIp { return Array(try await dedicated(try Self.account(account), loc, Self.tech(loc)).prefix(limit)) }
        var l = loc
        l.pinned = nil
        return try await recommend(l, limit, Self.tech(loc))
    }

    /// Nord's profiles rely on `cipher AES-256-CBC`, which OpenVPN 2.6 (and our engine) ignore for negotiation; Nord's
    /// servers still need CBC offered, so the 2.6-style equivalent is spelled out (verified live: without it the
    /// tunnel never comes up).
    private static let legacyCiphers = "\ndata-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC\ndata-ciphers-fallback AES-256-CBC\n"

    static func withLegacyCiphers(_ profile: String) -> String { profile + legacyCiphers }

    static func peer(_ sv: Server, _ key: String) -> WgPeer {
        WgPeer(name: sv.name, privateKey: key, address: ["10.5.0.2/32"], publicKey: sv.publicKey, endpoint: "\(sv.ip):51820", allowedIps: ["0.0.0.0/0"])
    }
}
