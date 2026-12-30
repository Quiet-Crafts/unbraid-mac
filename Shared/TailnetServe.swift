import Foundation

nonisolated enum TailnetServe {
    /// The Tailscale account [checked] reaches the tailnet with ("" for the first), nil when it doesn't.
    static func account(_ checked: String) -> String? {
        ConfigVet.reachesTailnet(checked) ? (try? ConfigVet.tailscaleAccount(checked)) ?? nil : nil
    }

    static let limit = 16
    static let targets = 1024...65535

    struct Entry: Codable, Equatable {
        var port, target: Int
        var web: Bool
        var program: String
        var on: Bool

        var name: String { TailnetServe.name(program) }
    }

    static func name(_ path: String) -> String {
        let parts = path.split(separator: "/")
        if let app = parts.first(where: { $0.hasSuffix(".app") && $0.count > 4 }) { return String(app.dropLast(4)) }
        return String(parts.last ?? "")
    }

    enum Check: Codable, Equatable {
        case invalid, listed, none, other, unknown
        case found(String)
    }

    enum Listening: String, Codable { case same, none, another, unknown }
    struct Status: Codable, Equatable {
        var Port: Int
        var State: String
        var Address: String?
    }
    enum Shown: Equatable {
        case off, starting, stopped, another, setup, failed, paused, disconnected, noReach, unknown, ready(String)
    }
    struct Row: Codable, Equatable {
        var entry: Entry
        var name: String
        var status: Status?
        var listening: Listening

        func shown(connected: Bool, paused: Bool, reach: Bool = true) -> Shown {
            if !entry.on { return .off }
            if !reach { return .noReach }
            if paused { return .paused }
            if !connected { return .disconnected }
            switch listening {
            case .none: return .stopped
            case .another: return .another
            case .unknown: return .unknown
            case .same: break
            }
            switch status?.State {
            case "ready" where status?.Address?.isEmpty == false: return .ready(status?.Address ?? "")
            case "needs-setup": return .setup
            case "failed": return .failed
            // The engine has not told anything yet, as right after a change of account.
            default: return .starting
            }
        }
    }

    private static func program(_ path: String) -> Bool {
        path.hasPrefix("/") && !path.hasSuffix("/") && !path.contains("\0") && path != "/sbin/launchd"
    }

    static func valid(_ entries: [Entry]) -> Bool {
        entries.count <= limit && Set(entries.map(\.port)).count == entries.count &&
        Set(entries.map(\.target)).count == entries.count && entries.allSatisfy {
            targets.contains($0.target) && ($0.port == $0.target || ($0.web && $0.port == 443)) && program($0.program)
        }
    }

    static func port(_ target: Int, web: Bool, in entries: [Entry]) -> Int? {
        guard targets.contains(target), entries.count < limit, !entries.contains(where: { $0.target == target }) else { return nil }
        return web && !entries.contains(where: { $0.port == 443 }) ? 443 : target
    }

    static func json(_ entries: [Entry]) -> String {
        struct Rule: Encodable { var Port, Target: Int; var Mode: String }
        guard valid(entries), let data = try? JSONEncoder().encode(entries.filter(\.on).map({
            Rule(Port: $0.port, Target: $0.target, Mode: $0.web ? "web" : "tcp")
        })) else { return "[]" }
        return String(decoding: data, as: UTF8.self)
    }

    static func check(_ target: Int, in entries: [Entry], owner: uid_t, listeners: [Inbound.Listener?]) -> Check {
        guard targets.contains(target) else { return .invalid }
        if entries.contains(where: { $0.target == target }) { return .listed }
        var result = Check.none
        for listener in listeners {
            guard let listener else { result = .unknown; continue }
            if listener.id == -1 { continue }
            guard listener.id > 0, listener.uid >= 0 else { result = .unknown; continue }
            guard listener.uid > 0, UInt32(listener.uid) == owner else {
                if result == .none { result = .other }
                continue
            }
            guard program(listener.path) else { result = .unknown; continue }
            return .found(listener.path)
        }
        return result
    }

    /// Each address has its own listener. Permission on one never covers the other.
    static func allows(_ entries: [Entry], target: Int, owner: uid_t, listener: Inbound.Listener?) -> Bool {
        guard case .found(let path) = check(target, in: [], owner: owner, listeners: [listener]) else { return false }
        return entries.contains { $0.on && $0.target == target && $0.program.utf8.elementsEqual(path.utf8) }
    }

    static func listening(_ entry: Entry, owner: uid_t, listeners: [Inbound.Listener?]) -> Listening {
        for listener in listeners {
            if case .found(let path) = check(entry.target, in: [], owner: owner, listeners: [listener]),
               entry.program.utf8.elementsEqual(path.utf8) { return .same }
        }
        switch check(entry.target, in: [], owner: owner, listeners: listeners) {
        case .none: return .none
        case .unknown: return .unknown
        default: return .another
        }
    }
}
