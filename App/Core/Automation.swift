import Foundation

/// Decisions shared by the Shortcuts actions and their tests.
nonisolated enum Automation {
    enum Failure: LocalizedError, CustomLocalizedStringResourceConvertible {
        case notReady, noSetup, firstStart, restartRequired, didntTurnOn, notOn, didntPause
        case profileGone, didntSwitch, switchInApp
        case noDevices, deviceGone, deviceOffline, notAnExit, noExitRoute, didntChangeExit
        case exitUsesVia
        case noFiles, tooManyFiles, cantSend, didntSend

        var localizedStringResource: LocalizedStringResource {
            switch self {
            case .notReady: "unbraid didn't get ready in time."
            case .noSetup: "Set up unbraid in the app first."
            case .firstStart: "Open unbraid and finish setting it up first."
            case .restartRequired: "Restart your Mac before turning on unbraid."
            case .didntTurnOn: "unbraid didn't turn on within 30 seconds."
            case .notOn: "unbraid needs to be on before you can pause it."
            case .didntPause: "unbraid didn't pause in time. Check it in unbraid."
            case .profileGone: "That profile is no longer in unbraid."
            case .didntSwitch: "unbraid didn't switch profiles in time. Check it in unbraid."
            case .switchInApp: "Open unbraid to finish switching profiles."
            case .noDevices: "Connect and sign in to Tailscale in unbraid first."
            case .deviceGone: "That device is no longer listed in Tailscale."
            case .deviceOffline: "That device is offline."
            case .notAnExit: "That device isn't available as an exit node."
            case .noExitRoute: "Add a Tailscale exit route in unbraid first."
            case .exitUsesVia: "A Tailscale exit node can't use Via. To use this node, choose “Straight to the server” under Via first."
            case .didntChangeExit: "unbraid didn't switch to that exit node in time. Your choice is saved. Check it in unbraid."
            case .noFiles: "Choose at least one file to send."
            case .tooManyFiles: "Send up to \(Taildrop.sendLimit) files at a time."
            case .cantSend: "unbraid can't send files to that device right now."
            case .didntSend: "unbraid didn't finish sending the files."
            }
        }

        var errorDescription: String? { String(localized: localizedStringResource) }
    }

    /// On, and not only holding everything back because the setup couldn't run.
    static func isOn(_ phase: Snapshot.Phase, _ standIn: RunState.StandIn) -> Bool { phase == .on && standIn == .none }

    /// [offline]: the setup couldn't run and every VPN app is held back, in the widgets' own words.
    static func status(_ phase: Snapshot.Phase, offline: Bool = false, profile: String?) -> String {
        let state = switch phase {
        case .on: offline ? "On, \(Snapshot.heldOffline.lowercased())" : "On"
        case .paused: "Paused"
        case .off: "Off"
        case .connecting: "Connecting"
        }
        return profile.map { "\(state) (\($0))" } ?? state
    }

    /// Profiles use the same saved identifier as the app's profile menu.
    static func profileToSwitch(_ id: String, in setup: Setup) throws -> String? {
        guard let profile = setup.profiles.first(where: { $0.id == id }) else { throw Failure.profileGone }
        return profile.name == setup.profile ? nil : profile.name
    }

    /// A saved key that hasn't enrolled this Mac can sign it in when the app applies a setup.
    static func wouldEnrollTailscale(_ setup: Setup, profile: String? = nil) -> Bool {
        guard setup.home.tsAuthKey != nil, setup.home.tsEnrolled == nil else { return false }
        var planned = setup
        if let profile { planned.use(profile) }
        return planned.tailscale
    }

    static func devices(_ session: TailnetDevices.Session?) throws -> [TailnetDevices.Device] {
        guard let session else { throw Failure.noDevices }
        let directory = TailnetDevices(session)
        return [directory.thisMac].compactMap { $0?.device } + directory.groups.flatMap { $0.rows.map(\.device) }
    }

    static func device(_ id: String, in session: TailnetDevices.Session?) throws -> TailnetDevices.Device {
        guard let device = try devices(session).first(where: { $0.id == id }) else { throw Failure.deviceGone }
        return device
    }

    static func address(_ device: TailnetDevices.Device) -> String? {
        TailnetDevices.Field.ipv4.value(in: device) ?? TailnetDevices.Field.ipv6.value(in: device)
    }

    static func exitAddress(_ device: TailnetDevices.Device, offered: String?) throws -> String {
        guard device.online else { throw Failure.deviceOffline }
        guard device.exitOption, let offered, !offered.isEmpty else { throw Failure.notAnExit }
        return offered
    }

    static func retargetExit(_ address: String, name: String?, in setup: inout Setup) throws {
        _ = try pickExit(nil, address: address, name: name, signedIn: [], in: &setup)
    }

    private static func assignments(_ p: Profile) -> Set<String> { Set([p.defaultRoute] + p.apps.values + p.sites.values) }

    private static func exitScope(_ s: Setup) -> (current: Set<String>, others: Set<String>) {
        let current = Set([s.defaultRoute] + s.apps.values + s.sites.values)
        let previous = [s.pendingSwitch?.before, s.pendingSwitch?.previous].compactMap { $0 }
        let profiles = s.profiles.filter { $0.name != s.profile } + previous
        let others = Set(profiles.flatMap(assignments))
        return (current, others.union(s.routes.filter { others.contains($0.id) }.compactMap(\.via)))
    }

    /// Saved exits the current picker can reuse, including unassigned routes on the Mac.
    static func exitRoutes(in setup: Setup, netbird: Bool = false) -> [Route] {
        let (current, others) = exitScope(setup)
        let exits = setup.routes.filter { (netbird ? $0.nbExit : $0.tsExit) != nil && $0.via == nil && !$0.viaNative }
        return exits.filter { current.contains($0.id) } + exits.filter { !current.contains($0.id) && !others.contains($0.id) }
    }

    @discardableResult
    static func pickExit(_ target: String?, address: String, name: String?, straight: Bool = false,
                         signedIn: Set<String>, in setup: inout Setup, netbird: Bool = false) throws -> String {
        let node = netbird ? \Route.nbExit : \Route.tsExit
        let display = netbird ? \Route.nbName : \Route.tsName
        let explicit = setup.route(target)
        if let explicit, !straight, explicit.via != nil || explicit.viaNative { throw Failure.exitUsesVia }
        let exits = netbird ? NbPicker.affectedRoutes(target, in: setup) : exitRoutes(in: setup)
        if target == nil, exits.isEmpty { throw Failure.noExitRoute }

        let (_, others) = exitScope(setup)
        let protected = others.union(setup.routes.compactMap(\.via))
        let hadRoute = setup.home.tailscale || (netbird && setup.home.netbird) || setup.home.wg != nil || setup.routes.contains { $0.imported || signedIn.contains($0.loc.provider) }
        var next = setup
        func fresh() -> String {
            var id: String
            repeat { id = "r" + UUID().uuidString.prefix(8).lowercased() } while next.route(id) != nil
            return id
        }
        func atNode(_ old: Route) -> String {
            if old[keyPath: node] == address, old.via == nil, !old.viaNative { return old.id }
            let copy = protected.contains(old.id)
            let id = copy ? fresh() : old.id
            var route = old[keyPath: node] != nil ? old : Route(id: old.id, hue: old.hue)
            route.id = id
            if copy { route.hue = next.nextHue }
            if old[keyPath: node] != address {
                route[keyPath: node] = address
                route[keyPath: display] = name
            }
            (route.via, route.viaNative) = (nil, false)
            if copy {
                next.routes.append(route)
                if next.defaultRoute == old.id { next.defaultRoute = id }
                next.apps = next.apps.mapValues { $0 == old.id ? id : $0 }
                next.sites = next.sites.mapValues { $0 == old.id ? id : $0 }
            } else if let index = next.routes.firstIndex(where: { $0.id == old.id }) { next.routes[index] = route }
            return id
        }

        var moved: [String: String] = [:]
        for exit in exits where moved[exit.id] == nil { moved[exit.id] = atNode(exit) }
        let id: String
        if let explicit { id = moved[explicit.id] ?? atNode(explicit) }
        else if let reuse = exits.first(where: { $0[keyPath: node] == address }) ?? exits.first, let picked = moved[reuse.id] { id = picked }
        else {
            id = fresh()
            var route = Route(id: id, hue: next.nextHue)
            route[keyPath: node] = address
            route[keyPath: display] = name
            next.routes.append(route)
        }
        if let target, target.hasPrefix("app:") { next.apps[String(target.dropFirst(4))] = id }
        else if target == "default" || !hadRoute { next.defaultRoute = id }
        setup = next
        return id
    }
}
