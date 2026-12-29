import Foundation

nonisolated enum NbPicker {
    static let subtitle = "NetBird exit node"
    static let section = "NetBird Exit Node"
    static let signInTitle = "Sign in to NetBird"
    static let settingsCaption = "Opens Settings"
    static let settingsTab = 7
    static let settingsButton = "NetBird Settings…"
    static let viaRefusal = "A NetBird exit node can't use Via. To use this node, choose “Straight to the server” under Via first."
    static let typedDetail = "As this route’s NetBird exit node"

    enum Warning: Equatable {
        case signedOut, refused, unreachable, gone

        var text: String {
            switch self {
            case .signedOut: "This Mac isn’t signed in to NetBird. This route is offline. Sign in under Settings › NetBird."
            case .refused: "NetBird’s server refused this Mac. This route is offline. Sign in again under Settings › NetBird."
            case .unreachable: "NetBird couldn’t connect. This route is offline. Check NetBird in Settings."
            case .gone: "NetBird doesn't offer this exit node. This route is offline. Choose another exit."
            }
        }

        var picker: String? {
            switch self {
            case .signedOut: "This Mac isn’t signed in to NetBird. Sign in, or pick another exit for this route."
            case .refused: "NetBird’s server refused this Mac. Sign in again, or pick another exit for this route."
            default: nil
            }
        }
    }

    static func signIn(home: Home, status: NbStatus?, hasExit: Bool) -> Warning? {
        if status?.needsLogin == true || (home.nbRefused && !(status?.state == "starting" && status?.registered == true) && status?.running != true) { return .refused }
        return hasExit && !home.netbirdReady ? .signedOut : nil
    }

    static func warning(_ route: Route, home: Home, status: NbStatus?) -> Warning? {
        guard let id = route.nbExit else { return nil }
        if let signIn = signIn(home: home, status: status, hasExit: true) { return signIn }
        if status?.state == "failed" || status?.retrying == true { return .unreachable }
        return status?.running == true && status?.offered.contains(id) == false ? .gone : nil
    }

    static func note(reach: Bool, running: Bool, hasNodes: Bool, replacing: [String]) -> String? {
        let availability: String? = if hasNodes { nil }
        else if running { "Your NetBird network offers this Mac no exit nodes." }
        else if !reach { "In Settings → NetBird, turn on “Reach your NetBird network” and connect. Or type the exit node’s network ID above." }
        else { "Connect to see your NetBird exit nodes, or type a network ID above." }
        let moves = replacing.isEmpty ? nil : "One exit node at a time. Picking another moves \(replacing.joined(separator: ", ")) to it."
        let line = [availability, moves].compactMap { $0 }.joined(separator: " ")
        return line.isEmpty ? nil : line
    }

    static func nodeName(_ node: NbStatus.ExitNode) -> String { Backup.label(node.label, or: label(node.id)) }
    static func label(_ id: String) -> String { Backup.label(id, or: "NetBird", 253) }
    static func name(_ route: Route, id: String) -> String { Backup.label(route.nbName, or: label(id)) }

    static func gone(_ route: Route?, status: NbStatus?) -> String? {
        guard let route, let id = route.nbExit, status?.running == true, status?.offered.contains(id) == false else { return nil }
        return "NetBird no longer offers this route’s exit node, \(name(route, id: id)). This route is offline until you pick another."
    }

    private static func noControls(_ id: String) -> Bool {
        id.unicodeScalars.allSatisfy { $0.properties.generalCategory != .control }
    }

    static func validID(_ id: String) -> Bool {
        !id.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && id.utf16.count <= 253 && noControls(id)
    }

    static func canPick(_ id: String, home: Home, status: NbStatus?, supported: Bool = Setup.netbirdSupported) -> Bool {
        supported && home.netbirdReady && signIn(home: home, status: status, hasExit: true) == nil && validID(id)
            && (status?.running != true || status?.offered.contains(id) == true)
    }

    static func nodes(status: NbStatus?, remembered: [NbStatus.ExitNode]) -> [NbStatus.ExitNode] {
        var seen = Set<String>()
        return (status?.running == true ? status?.exitNodes ?? [] : remembered).filter {
            validID($0.id) && seen.insert($0.id).inserted
        }
    }

    static func typed(_ query: String, running: Bool, offered: Set<String>) -> String? {
        let id = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !running, validID(id), noControls(query), !offered.contains(id) else { return nil }
        return id
    }

    static func serversNote(hasServers: Bool, supported: Bool = Setup.netbirdSupported) -> String {
        if hasServers { return "Add or manage servers in Settings." }
        return supported
            ? "No servers yet. Add a WireGuard, OpenVPN or Shadowsocks server, or turn on Tailscale or NetBird, in Settings."
            : "No servers yet. Add a WireGuard, OpenVPN or Shadowsocks server, or turn on Tailscale, in Settings."
    }

    static func typedTitle(_ id: String) -> String { "Use \(label(id))" }

    static func routeID(_ target: String, in setup: Setup) -> String {
        target == "default" ? setup.defaultRoute : target.hasPrefix("app:") ? setup.routeOf(String(target.dropFirst(4))) : target
    }

    static func affectedRoutes(_ target: String?, in setup: Setup) -> [Route] {
        let offered = Automation.exitRoutes(in: setup, netbird: true)
        let activeIDs = Set(setup.activeRoutes.map(\.id))
        if let route = offered.first(where: { $0.id == target && !activeIDs.contains($0.id) }) { return [route] }
        let active = offered.filter { activeIDs.contains($0.id) }
        return active.isEmpty ? Array(offered.prefix(1)) : active
    }

    /// The routes the note names: they move to the exit picked for `target`. An app's own route moves too, so it is named
    /// when the default, another app or a website uses it as well.
    static func replacements(_ target: String, in setup: Setup) -> [Route] {
        let id = routeID(target, in: setup)
        let shared = target.hasPrefix("app:") && (setup.defaultRoute == id || setup.sites.values.contains(id)
            || setup.apps.contains { $0.value == id && $0.key != target.dropFirst(4) })
        return affectedRoutes(target, in: setup).filter { shared || $0.id != id }
    }

    struct Rows {
        let ready: Bool
        let signIn: String?
        let matches: [NbStatus.ExitNode]
        let typed: String?
        let note: String?
        let gone: String?
        let showSection: Bool

        init(setup: Setup, target: String, status: NbStatus?, nodes: [NbStatus.ExitNode], query: String,
             supported: Bool = Setup.netbirdSupported) {
            let route = setup.route(NbPicker.routeID(target, in: setup))
            signIn = supported ? NbPicker.signIn(home: setup.home, status: status, hasExit: route?.nbExit != nil)?.picker : nil
            ready = supported && setup.home.netbirdReady && signIn == nil
            let search = query.trimmingCharacters(in: .whitespacesAndNewlines)
            let running = status?.running == true
            matches = ready ? nodes.filter {
                search.isEmpty || NbPicker.nodeName($0).localizedStandardContains(search) || NbPicker.label($0.id).localizedStandardContains(search)
            } : []
            typed = ready ? NbPicker.typed(query, running: running, offered: Set(nodes.map(\.id))) : nil
            showSection = ready && (search.isEmpty || !matches.isEmpty || typed != nil)
            note = showSection ? NbPicker.note(reach: setup.home.netbird, running: running, hasNodes: !nodes.isEmpty || !search.isEmpty,
                                              replacing: NbPicker.replacements(target, in: setup).map(\.name)) : nil
            gone = ready && search.isEmpty ? NbPicker.gone(route, status: status) : nil
        }
    }

    static func profileRefusal(_ id: String, editing: Setup, running: Setup?) -> String? {
        guard let running, running.profile != editing.profile, running.home.nbAccount == editing.home.nbAccount,
              let route = Compiler.netbirdExitChoice(running, running.activeRoutes), let exit = route.nbExit,
              exit != id else { return nil }
        let profile = Backup.label(running.profile, or: "The setup in use")
        return "\(profile) uses the NetBird exit node \(name(route, id: exit)). NetBird uses one exit node at a time: pick that one here, or this one once this profile is in use."
    }

    struct HomeRow: Equatable {
        let title: String
        let detail: String
        let connected: Bool

        init?(home: Home, status: NbStatus?, supported: Bool = Setup.netbirdSupported) {
            guard supported, home.netbird else { return nil }
            let signIn = !home.netbirdReady || NbPicker.signIn(home: home, status: status, hasExit: false) != nil
            title = status?.networks.routed.compactMap(Compiler.canonical).joined(separator: ", ").nilIfEmpty ?? "Your NetBird network"
            detail = status?.homeLine(signIn: signIn) ?? (signIn ? "NetBird · Sign-in needed" : "NetBird")
            connected = status?.running == true && !signIn
        }
    }
}
