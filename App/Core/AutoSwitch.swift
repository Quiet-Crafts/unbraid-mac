import Foundation

/// The networks the user told unbraid to remember, and the profile to use on each: what switches profile by itself.
/// Kept apart from the setup: nothing here changes what the engine runs until a switch is made.
nonisolated struct NetworkRules: Codable, Equatable, Sendable {
    struct Known: Codable, Equatable, Identifiable, Sendable {
        /// The network's reading when it was remembered (`NetworkMark.current`): its routers' fingerprints.
        var id: String
        var name: String
        /// The profile to use here; nil = don't switch on this network.
        var profile: String?
        var added: Date
    }

    static let max = 20
    static let nameLimit = 24

    /// Scrambles this install's fingerprints, so they mean nothing anywhere else.
    var salt = UUID().uuidString
    var known: [Known] = []
    /// The profile for any network that isn't remembered; nil = don't switch there.
    var elsewhere: String?
    /// "Switch profiles by Wi-Fi name": off until the user turns it on. Off, `onWifi` is kept and does nothing.
    var byName = false
    /// Each Wi-Fi's own profile, by its exact name (`wifiName`).
    var onWifi: [String: String] = [:]
    /// "Pause on trusted Wi-Fi": the names, and the home tunnel they were trusted for. Another tunnel trusts none of them.
    private(set) var trustedWifi: [String] = []
    private(set) var trustedPeer: String?

    func trusted(for peer: String?) -> [String] { peer != nil && peer == trustedPeer ? trustedWifi : [] }

    /// False when the name can't be used or no more fit.
    @discardableResult
    mutating func trust(wifi raw: String, peer: String) -> Bool {
        guard let name = Self.wifiName(raw) else { return false }
        var names = trusted(for: peer)
        if !names.contains(name) {
            guard names.count < Self.maxWifi else { return false }
            names.append(name)
        }
        (trustedWifi, trustedPeer) = (names, peer)
        return true
    }

    mutating func distrust(wifi name: String) { trustedWifi.removeAll { $0 == name } }

    /// The same but for the Wi-Fi networks trusted for a pause.
    func switchesAs(_ other: NetworkRules) -> Bool {
        var other = other
        (other.trustedWifi, other.trustedPeer) = (trustedWifi, trustedPeer)
        return self == other
    }

    static let maxWifi = 64

    init(salt: String = UUID().uuidString) { self.salt = salt }

    var isEmpty: Bool { elsewhere == nil && known.allSatisfy { $0.profile == nil } && (!byName || onWifi.isEmpty) }

    /// A Wi-Fi name as a rule may hold it, kept exactly as macOS gives it (case and spaces), else nil: blank, the
    /// placeholder for a name that can't be read, a control character, or more than the 32 bytes a name can be. The
    /// one rule for reading a name, typing one and restoring one.
    static func wifiName(_ raw: String) -> String? {
        guard !raw.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, raw != "<unknown ssid>", raw.utf8.count <= 32,
              !raw.unicodeScalars.contains(where: { $0.properties.generalCategory == .control }) else { return nil }
        return raw
    }

    /// What decisions go by on a Wi-Fi with a profile of its own: never a router's fingerprint (those are hex).
    private static let wifiPrefix = "wifi:"

    /// A mark that stands for a Wi-Fi name, not for routers.
    static func isName(_ mark: String) -> Bool { mark.hasPrefix(wifiPrefix) }

    /// The key of the name rule that applies on `wifi`: only while the switch is on, only for a Wi-Fi with a password
    /// (an open one could copy the name), only where that name has a profile. Nil: the rules by router apply, as before.
    func wifiKey(_ wifi: WifiNetwork?) -> String? {
        // Byte for byte: a name that only compares equal (another spelling of an accent) is another Wi-Fi.
        guard byName, let wifi, wifi.secured, onWifi.keys.contains(where: { $0.utf8.elementsEqual(wifi.name.utf8) }) else { return nil }
        return Self.wifiPrefix + wifi.name
    }

    /// A restored backup's Wi-Fi names replace this Mac's; the remembered routers stay (a backup never holds them).
    mutating func restore(_ wifi: Backup.Wifi?) {
        if let wifi { (byName, onWifi) = (wifi.on, wifi.names) }
    }

    /// Gives `raw` the profile `profile`, or takes its rule away (nil). False when the name can't be used or no more fit.
    @discardableResult
    mutating func assign(wifi raw: String, profile: String?) -> Bool {
        guard let name = Self.wifiName(raw), profile == nil || onWifi[name] != nil || onWifi.count < Self.maxWifi else { return false }
        onWifi[name] = profile
        return true
    }

    /// What the Profiles menu says of the Wi-Fi the Mac is on. `unreadable`: the switch is on and macOS gives no names.
    enum WifiEntry: Equatable { case assigned(wifi: String, profile: String), unassigned(wifi: String), unreadable }

    /// Nil: the menu says nothing, as with the switch off. A Wi-Fi without a password can't have a profile, and a full
    /// list takes no more; both are said in Manage Profiles.
    func entry(_ wifi: WifiNetwork?, readable: Bool, profiles: [String]) -> WifiEntry? {
        guard byName, !profiles.isEmpty else { return nil }
        guard readable else { return .unreadable }
        guard let wifi, wifi.secured, Self.wifiName(wifi.name) != nil else { return nil }
        guard let saved = onWifi.first(where: { $0.key == wifi.name }) else {
            return onWifi.count < Self.maxWifi ? .unassigned(wifi: wifi.name) : nil
        }
        // A name that only compares equal is another Wi-Fi, and the list can't hold both.
        return saved.key.utf8.elementsEqual(wifi.name.utf8) ? .assigned(wifi: wifi.name, profile: saved.value) : nil
    }

    /// The profile set for the network read as `mark`: its own if it is remembered (which may be none), else the one
    /// for any other network.
    func profile(on mark: String) -> String? {
        if mark.hasPrefix(Self.wifiPrefix) { return onWifi[String(mark.dropFirst(Self.wifiPrefix.count))] ?? elsewhere }
        return network(mark).map(\.profile) ?? elsewhere
    }

    /// The routers' fingerprints in a reading.
    static func members(_ mark: String) -> Set<Substring> { LocalNetworks.members(mark) }

    /// The remembered network read as `mark`: one whose routers include every router seen now. A home with two routers
    /// stays itself while one is away; a network with a router of its own beside one that looks like home's is never
    /// taken for home. Where several remembered networks hold every router seen: `preferring` (the network the Mac was
    /// already taken to be on, so routers coming and going never move it to another), else the one read exactly so,
    /// else none: which was remembered first never decides.
    func network(_ mark: String, preferring id: String? = nil) -> Known? {
        let now = Self.members(mark)
        guard !now.isEmpty else { return nil }
        let all = known.filter { now.isSubset(of: Self.members($0.id)) }
        if let id, let kept = all.first(where: { $0.id == id }) { return kept }
        if let exact = all.first(where: { $0.id == mark }) { return exact }
        return all.count == 1 ? all[0] : nil
    }

    /// What decisions go by for a reading: the remembered network's own name, else the reading itself.
    func identity(_ mark: String, preferring id: String? = nil) -> String { network(mark, preferring: id)?.id ?? mark }

    /// A name as it is kept: trimmed, without control or direction characters, not longer than the limit, not one
    /// already used. Nil when nothing usable is left.
    func name(_ raw: String, except id: String? = nil) -> String? {
        let cleaned = String(raw.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) && !Self.directional.contains($0) })
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty, cleaned.count <= Self.nameLimit,
              !known.contains(where: { $0.id != id && $0.name.compare(cleaned, options: [.caseInsensitive]) == .orderedSame }) else { return nil }
        return cleaned
    }

    private static let directional = CharacterSet(charactersIn: "\u{200E}\u{200F}\u{202A}\u{202B}\u{202C}\u{202D}\u{202E}\u{2066}\u{2067}\u{2068}\u{2069}\u{061C}\u{2028}\u{2029}")

    /// Remembers the network with fingerprint `mark` under `name`. False when it is already remembered, the name
    /// can't be used, or no more fit.
    @discardableResult
    mutating func remember(_ mark: String, name raw: String, profile: String?, now: Date = .now) -> Bool {
        guard !AutoSwitch.isUnrecognised(mark), !Self.members(mark).isEmpty, known.count < Self.max, network(mark) == nil, let name = name(raw) else { return false }
        known.append(Known(id: mark, name: name, profile: profile, added: now))
        return true
    }

    mutating func forget(network id: String) { known.removeAll { $0.id == id } }

    /// A profile was renamed: its rules follow it.
    mutating func renamed(_ old: String, to new: String) {
        for i in known.indices where known[i].profile == old { known[i].profile = new }
        if elsewhere == old { elsewhere = new }
        onWifi = onWifi.mapValues { $0 == old ? new : $0 }
    }

    /// A profile was deleted: nothing switches to it any more.
    mutating func deleted(_ profile: String) {
        for i in known.indices where known[i].profile == profile { known[i].profile = nil }
        if elsewhere == profile { elsewhere = nil }
        onWifi = onWifi.filter { $0.value != profile }
    }

    /// Clear router rules naming a profile that no longer exists.
    mutating func tidy(profiles: [String]) {
        for i in known.indices where known[i].profile.map({ !profiles.contains($0) }) == true { known[i].profile = nil }
        if let e = elsewhere, !profiles.contains(e) { elsewhere = nil }
    }

    /// A restore without Wi-Fi names keeps the assignments, even if their profiles are missing.
    func forSwitching(profiles: [String]) -> NetworkRules {
        var rules = self
        rules.onWifi = onWifi.filter { profiles.contains($0.value) }
        return rules
    }
}

nonisolated extension NetworkRules {
    private enum CodingKeys: String, CodingKey { case salt, known, elsewhere, byName, onWifi, trustedWifi, trustedPeer }

    // A file from before the Wi-Fi names holds neither: read as off and empty, and written so again.
    init(from d: Decoder) throws {
        let c = try d.container(keyedBy: CodingKeys.self)
        salt = try c.decode(String.self, forKey: .salt)
        known = try c.decode([Known].self, forKey: .known)
        elsewhere = try c.decodeIfPresent(String.self, forKey: .elsewhere)
        byName = try c.decodeIfPresent(Bool.self, forKey: .byName) ?? false
        onWifi = try c.decodeIfPresent([String: String].self, forKey: .onWifi) ?? [:]
        trustedWifi = try c.decodeIfPresent([String].self, forKey: .trustedWifi) ?? []
        trustedPeer = try c.decodeIfPresent(String.self, forKey: .trustedPeer)
    }

    func encode(to e: Encoder) throws {
        var c = e.container(keyedBy: CodingKeys.self)
        try c.encode(salt, forKey: .salt)
        try c.encode(known, forKey: .known)
        try c.encodeIfPresent(elsewhere, forKey: .elsewhere)
        if byName { try c.encode(byName, forKey: .byName) }
        if !onWifi.isEmpty { try c.encode(onWifi, forKey: .onWifi) }
        if !trustedWifi.isEmpty { try c.encode(trustedWifi, forKey: .trustedWifi) }
        try c.encodeIfPresent(trustedPeer, forKey: .trustedPeer)
    }
}

/// Decides when the profile set for the network the Mac is on is switched to. Only ever while connected, a few seconds
/// after the network changed, and never against a choice the user made by hand on this network.
nonisolated enum AutoSwitch {
    /// How long a network must last before a switch, so a handover or a short drop passes without one.
    static let settle: Duration = .seconds(5)
    /// How long a network may give no acceptable reading before it counts as one unbraid can't recognise: one wait for
    /// every case, so a network that merely looks like a remembered one never keeps its profile.
    static let unrecognisedAfter: Duration = .seconds(20)
    /// Offline for no longer than this while awake, the Mac is still on the network it was on (a roam, a blip).
    static let blip: Duration = .seconds(10)
    /// What a network that gives no fingerprint goes by: never a fingerprint (those are hex), so it is never remembered
    /// and its profile is the one for any other network. All such networks look the same.
    static let unrecognised = "unrecognised"
    static func isUnrecognised(_ mark: String) -> Bool { mark == unrecognised }

    /// What was last decided on: the network (a remembered one by its own name, so a router coming or going doesn't
    /// make it another) and the profile its rule named. Nothing more happens until either changes, so a profile picked
    /// by hand stays through a change to the rules of another network.
    struct Acted: Equatable, Sendable {
        var mark: String
        var profile: String?
        init(mark: String, rules: NetworkRules) { self.mark = rules.identity(mark); profile = rules.profile(on: self.mark) }
    }

    enum Step: Equatable, Sendable {
        case none
        case to(String)
        /// Not switched, and why, for one notification.
        case blocked(String)
    }

    /// On the network with fingerprint `mark`, with setup `s` and rules `rules`. `acted`: what was last decided on.
    /// `over`: whether using that profile takes a provider over its connection limit (the app would ask first, which
    /// nothing here can).
    static func decide(_ s: Setup, rules: NetworkRules, mark: String, acted: Acted?, over: (Setup) -> Bool) -> Step {
        guard acted != Acted(mark: mark, rules: rules), let name = rules.profile(on: mark), name != s.profile,
              let target = s.profiles.first(where: { $0.name == name }) else { return .none }
        // A profile whose default route is gone can't be used; the Profiles page says so on its row.
        guard target.defaultRoute == DIRECT || s.route(target.defaultRoute) != nil else { return .none }
        // A setup that is no profile yet would be replaced without a way back: it is the user's to save first.
        guard s.profile != nil else { return .blocked("Not switched to \(name): your current setup isn't saved as a profile. Save it as a profile, or choose a profile yourself.") }
        var next = s
        next.use(name)
        return over(next) ? .blocked("Not switched to \(name): it needs more connections than a provider allows. Choose it yourself to decide what to do.") : .to(name)
    }
}
