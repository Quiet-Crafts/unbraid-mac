import Foundation

nonisolated enum LocalNetworksOffer {
    enum Shown: Equatable {
        case signedOut, reachOff, off, turningOn, turningOff, onFailed, offFailed, paused, unbraidOff, reconnect, waiting, away
        case sharing([String]), mixed(Int, Int, Int)
    }

    static func shown(signedIn: Bool, reach: Bool, choice: [String], saving: Bool?, failed: ExitNodeOffer.Failure?,
                      states: [LocalNetworks.State], connected: Bool, paused: Bool, running: Bool) -> Shown {
        if !signedIn { return .signedOut }
        if !reach { return .reachOff }
        if saving == false { return .turningOff }
        if failed == .off { return .offFailed }
        if saving == true { return .turningOn }
        // A refused edit leaves what was shared before: that is what the line tells.
        if choice.isEmpty { return failed == .on ? .onFailed : .off }
        if paused { return .paused }
        if !connected { return .unbraidOff }
        if !running { return .reconnect }
        let here = states.filter { choice.contains($0.range) && $0.here }
        if here.isEmpty { return .away }
        let active = here.filter(\.approved).map(\.range)
        if active.count == choice.count { return .sharing(active) }
        if active.isEmpty && here.count == choice.count { return .waiting }
        return .mixed(active.count, here.count - active.count, choice.count - here.count)
    }
}

enum LocalNetworksText {
    static let title = "Share local networks"
    static let selected = "Selected networks"

    static func line(_ shown: LocalNetworksOffer.Shown) -> String {
        switch shown {
        case .signedOut: ExitNodeText.line(.signedOut)
        case .reachOff: ExitNodeText.line(.reachOff)
        case .off: "Share printers, storage and other devices on networks you choose."
        case .turningOn: ExitNodeText.line(.turningOn)
        case .turningOff: ExitNodeText.line(.turningOff)
        case .onFailed: "Couldn't start sharing. Try again."
        case .offFailed: ExitNodeText.line(.offFailed)
        case .paused: ExitNodeText.line(.paused)
        case .unbraidOff: ExitNodeText.line(.unbraidOff)
        case .reconnect: ExitNodeText.line(.reconnect)
        case .waiting: ExitNodeText.line(.waiting)
        case .away: "This Mac isn't connected to any selected network."
        case .sharing(let ranges): ranges.count == 1 ? "Sharing \(ranges[0])." : "Sharing \(ranges.count) networks."
        case let .mixed(active, pending, unavailable):
            [(active, "active"), (pending, "awaiting approval"), (unavailable, "unavailable")]
                .filter { $0.0 > 0 }.map { "\($0.0) \($0.1)" }.joined(separator: ", ") + "."
        }
    }

    static func approval(name: String, ownServer: Bool, exit: Bool, pending: [String]) -> String {
        let also = exit ? "Use as exit node and " : ""
        let text = ownServer || pending.isEmpty ? ExitNodeText.approval(name: name, ownServer: ownServer)
            : "In Machines, open the menu for \(name) and choose Edit route settings. Select \(also)the networks listed here, then Save. Or ask your Tailscale admin."
        return ([text] + pending).joined(separator: "\n")
    }
}
