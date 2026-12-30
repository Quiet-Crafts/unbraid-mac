import Foundation

/// "Let devices reach this Mac": the rules the app and the tunnel extension share. The extension keeps the choice, per
/// user, sealed beside that user's Tailscale identity, and asks `answer` which program a device may reach.
nonisolated enum Inbound {
    /// An IPv4 address a tailnet gives its devices (100.64.0.0/10), read as text only: nothing is looked up.
    static func isTailnetAddress(_ s: String) -> Bool {
        let parts = s.split(separator: ".", omittingEmptySubsequences: false)
        let numbers = parts.compactMap { p in UInt8(p).flatMap { String($0) == p ? Int($0) : nil } }
        return parts.count == 4 && numbers.count == 4 && numbers[0] == 100 && (64...127).contains(numbers[1])
    }

    /// The saved choice: there is one only while the switch is on. `node` is the sealed node identity it was made for
    /// (user, control server and node key) and `address` that node's IPv4, both learnt once Tailscale reports them.
    struct Record: Codable, Equatable, Sendable {
        var node: String?
        var address: String?

        /// The record once the engine reports [node] at [address]; nil when it was made for another node: it goes.
        func noting(node: String, address: String?) -> Record? {
            guard self.node == nil || self.node == node else { return nil }
            return Record(node: node, address: address.flatMap { Inbound.isTailnetAddress($0) ? $0 : nil } ?? self.address)
        }
    }

    /// Which programs the running setup lets devices reach, as patterns of program paths (`Compiler.pattern`).
    struct Policy: Codable, Equatable, Sendable {
        /// A program no rule names follows the default route: reachable while that route runs, or is Direct.
        var byDefault: Bool
        /// Never reachable, whatever else names them.
        var refuse: [String]
        /// Reachable although the default isn't: programs with a route of their own that runs.
        var allow: [String]
        /// macOS's own services (`services`) are let in too: the user asked for them.
        var sharing: Bool

        /// Off unless asked for: the callers that don't know `sharing` ask for no service.
        init(byDefault: Bool, refuse: [String], allow: [String], sharing: Bool = false) {
            (self.byDefault, self.refuse, self.allow, self.sharing) = (byDefault, refuse, allow, sharing)
        }

        /// An app that doesn't know `sharing` asks for no service.
        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            byDefault = try c.decode(Bool.self, forKey: .byDefault)
            refuse = try c.decode([String].self, forKey: .refuse)
            allow = try c.decode([String].self, forKey: .allow)
            sharing = try c.decodeIfPresent(Bool.self, forKey: .sharing) ?? false
        }

        /// Whether the way is open to at least one of macOS's own services: asked for, and reachable by the rules.
        var reachesAnyService: Bool {
            guard sharing, let rules = Rules(self) else { return false }
            return Inbound.services.values.contains(where: rules.reachable)
        }
    }

    /// The programs macOS starts for everybody, on the port each listens to (Remote Login, File Sharing, Screen Sharing),
    /// as launchd names them in /System/Library/LaunchDaemons.
    static let services: [Int32: String] = [
        22: "/usr/libexec/sshd-keygen-wrapper",
        445: "/usr/sbin/smbd",
        5900: "/System/Library/CoreServices/RemoteManagement/screensharingd.bundle/Contents/MacOS/screensharingd",
    ]

    /// A `Policy` with its patterns ready. Nil when one can't be read: nothing is reachable then.
    struct Rules: Sendable {
        private let byDefault: Bool
        private let refuse: [NSRegularExpression], allow: [NSRegularExpression]
        /// macOS's own services are let in.
        let sharing: Bool

        init?(_ p: Policy) {
            let refuse = p.refuse.compactMap { try? NSRegularExpression(pattern: $0) }
            let allow = p.allow.compactMap { try? NSRegularExpression(pattern: $0) }
            guard refuse.count == p.refuse.count, allow.count == p.allow.count else { return nil }
            (byDefault, self.refuse, self.allow, sharing) = (p.byDefault, refuse, allow, p.sharing)
        }

        func reachable(_ path: String) -> Bool {
            func any(_ list: [NSRegularExpression]) -> Bool {
                list.contains { $0.firstMatch(in: path, range: NSRange(path.startIndex..., in: path)) != nil }
            }
            return !any(refuse) && (byDefault || any(allow))
        }
    }

    /// What the engine's lookup found listening: `id` stands for the program, `uid` is the sockets' user.
    struct Listener: Equatable, Sendable {
        var id: Int32
        var path: String
        var uid: Int32
    }

    enum Answer: Equatable, Sendable { case program(Int32), nobody, refused, unknown }

    /// Who may be reached at [local], on [port] over [ipProtocol], while the way is open for [owner] with [rules].
    /// [listener]: the engine's lookup, nil when it can't tell. As on Android, where only an app's own user number counts:
    /// here only a program [owner] runs. Root's and other users' are refused, and with them what macOS runs for everybody
    /// (File Sharing, Screen Sharing, Remote Login), which launchd holds until someone connects: unless the user asked for
    /// those, and then only the three in `services`, over TCP, on their own port, and only while the rules let them in.
    static func answer(ipProtocol: Int32, local: String, port: Int32, owner: uid_t, rules: Rules?,
                       listener: () -> Listener?) -> Answer {
        // IPv4 only in this version.
        guard let rules, !local.contains(":") else { return .refused }
        guard let found = listener() else { return .unknown }
        if found.id == -1 { return .nobody }
        // launchd's while nobody is connected, the service's own from the first connection until it stops.
        if found.id > 0, found.uid == 0, rules.sharing, ipProtocol == 6, let program = services[port],
           found.path == "/sbin/launchd" || found.path == program, rules.reachable(program) { return .program(found.id) }
        guard found.id > 0, found.uid > 0, UInt32(found.uid) == owner, !found.path.isEmpty,
              found.path != "/sbin/launchd", rules.reachable(found.path) else { return .refused }
        return .program(found.id)
    }

    /// A later Off always wins: every On and every opening carries the moment it was decided (system uptime), and one
    /// decided before the user's last Off is refused. An Off takes a while, so it deletes only while no later On stands.
    struct Order: Sendable {
        private var offs: [uid_t: UInt64] = [:]
        private var ons: [uid_t: UInt64] = [:]
        private var openings: [uid_t: UInt64] = [:]
        mutating func on(_ uid: uid_t, at: UInt64) { ons[uid] = max(ons[uid] ?? 0, at) }
        /// Whether the Off decided at [at] is still the latest word.
        func stands(_ uid: uid_t, off at: UInt64) -> Bool { (ons[uid] ?? 0) < at }
        mutating func off(_ uid: uid_t, at: UInt64) { offs[uid] = max(offs[uid] ?? 0, at) }
        func allows(_ uid: uid_t, at: UInt64) -> Bool { at > (offs[uid] ?? 0) }
        /// Whether the opening asked for at [at] may go ahead: also not when a newer one was here first, whose rules stand.
        mutating func opens(_ uid: uid_t, at: UInt64) -> Bool {
            guard allows(uid, at: at), at >= (openings[uid] ?? 0) else { return false }
            openings[uid] = at
            return true
        }
    }

    /// The opening in force, and which app connection holds it. It closes with that connection at once, unless the app said
    /// first that it quits: then the app that comes back within `comeBack` and asks for the very same takes it over, and
    /// what is connected stays connected.
    struct Held: Equatable, Sendable {
        /// Everything an opening depends on. Any difference makes another one.
        struct What: Equatable, Sendable {
            var owner: uid_t
            var revision: String
            var policy: Policy
            var instance: Int64
            var stableID: String
            var userID: Int64
            var addresses: [String]
        }
        /// One connection's hold on it.
        struct Hold: Equatable, Sendable { var arm: Int64, number: Int }
        enum End: Equatable, Sendable { case nothing, close, closeLater }
        static let comeBack: Duration = .seconds(30)

        let what: What
        private(set) var hold: Hold
        private var quitting = false

        init(arm: Int64, what: What) { (self.what, hold) = (what, Hold(arm: arm, number: 0)) }

        /// The app that holds it is about to quit.
        mutating func quits(_ hold: Hold) { if hold == self.hold { quitting = true } }
        /// What the end of the connection with [hold] means, asked again once `comeBack` has passed.
        func ended(_ hold: Hold) -> End { hold != self.hold ? .nothing : quitting ? .closeLater : .close }
        /// The next app asks for [what]: its hold, if it may take this over.
        mutating func takeOver(_ what: What) -> Hold? {
            guard quitting, what == self.what else { return nil }
            quitting = false
            hold.number += 1
            return hold
        }
    }

    /// One opening, as the app asks it: the engine revision it judged, and who may be reached under that setup.
    struct Open: Codable, Sendable {
        var revision: String
        var policy: Policy
        var at: UInt64
    }
}
