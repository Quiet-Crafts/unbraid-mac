import Foundation

/// The app's side of "Offer this Mac as an exit node": what the switch's row says, as pure functions. No state and no
/// calls (see `ExitNodeControl`).
nonisolated enum ExitNodeOffer {
    /// What the row says. The switch shows the saved choice; only Tailscale's approval and the engine's own state say
    /// that this Mac is sharing.
    enum Shown: Equatable, Sendable {
        case signedOut, reachOff, off, turningOn, turningOff, onFailed, offFailed, exitInUse, paused, unbraidOff, reconnect, waiting, sharing
    }

    /// The change that didn't work. After a failed On nothing is shared; after a failed Off something may be.
    enum Failure: Sendable { case on, off }

    /// [approved]: Tailscale lets this Mac be used as an exit node, as the engine reports it. [engineOffers]: the
    /// engine that runs was built to share (`ExitNodeControl.sharing`).
    static func shown(signedIn: Bool, reach: Bool, exitInUse: Bool, choice: Bool, saving: Bool?, failed: Failure?,
                      approved: Bool?, connected: Bool, paused: Bool, running: Bool, engineOffers: Bool) -> Shown {
        if !signedIn { return .signedOut }
        if !reach { return .reachOff }
        if saving == false { return .turningOff }
        if failed == .off { return .offFailed }
        if saving == true { return .turningOn }
        // An exit node in use: off, the switch is disabled; on, it stays on and offers nothing meanwhile.
        if exitInUse { return .exitInUse }
        if !choice { return failed == .on ? .onFailed : .off }
        if paused { return .paused }
        if !connected { return .unbraidOff }
        if !running { return .reconnect }
        if approved == true, engineOffers { return .sharing }
        return .waiting
    }

    /// Whether the switch can be touched: never while signed out, without Reach your tailnet or while a change waits;
    /// with an exit node in use, only to turn it off.
    static func switchEnabled(signedIn: Bool, reach: Bool, exitInUse: Bool, on: Bool, saving: Bool?) -> Bool {
        saving == nil && signedIn && reach && !(exitInUse && !on)
    }
}

/// The words of "Offer this Mac as an exit node".
enum ExitNodeText {
    static let section = "Share this Mac's connection"
    static let title = "Offer this Mac as an exit node"
    static let approvalTitle = "Approval needed in Tailscale"
    static let adminConsole = "https://login.tailscale.com/admin/machines"
    static let footer = "Sharing stops when you pause or turn off unbraid, or when this Mac sleeps. Only IPv4 connections are supported."

    static func line(_ s: ExitNodeOffer.Shown) -> String {
        switch s {
        case .signedOut: InboundText.line(.signedOut)
        case .reachOff: InboundText.line(.reachOff)
        case .off: "Let others use this Mac's internet connection."
        case .turningOn: "Turning on…"
        case .turningOff: "Turning off…"
        case .onFailed: "Couldn't save this choice. Try again."
        case .offFailed: "Couldn't stop sharing. Pause unbraid and try again."
        case .exitInUse: "Stop using the exit node in Routes first."
        case .paused: "Sharing paused. Resume unbraid to continue."
        case .unbraidOff: "Sharing stopped. Turn on unbraid to continue."
        case .reconnect: "Waiting for Tailscale to reconnect."
        case .waiting: "Waiting for approval in Tailscale."
        case .sharing: "Sharing this Mac's internet connection."
        }
    }

    /// The row that shows only while waiting: how to get this Mac approved, with a server of one's own or without.
    static func approval(name: String, ownServer: Bool) -> String {
        ownServer ? "Ask your server administrator to approve \(name)."
            : "In Machines, open the menu for \(name) and choose Edit route settings. Select Use as exit node, then Save. Or ask your Tailscale admin."
    }

    static let confirmTitle = "Offer this Mac as an exit node?"
    static let confirm = [
        "People allowed by your Tailscale rules can use this Mac's regular internet connection.",
        "Their traffic bypasses unbraid's VPN routes. Websites see this network's public IP address.",
        "Tailscale approval is required. Sites that require IPv6 won't work through this Mac.",
    ]
}
