import CryptoKit
import Foundation

/// The app's side of "Let devices reach this Mac": who may be reached under a setup, when a saved choice no longer
/// holds, when to open the way, and what the screen says. No state and no calls (see `InboundControl`).
extension Inbound {
    /// Who may be reached under [input], the setup that runs. Refused: apps on Block or set to Direct, apps whose route
    /// doesn't run, every saved proxy server's program, and unbraid itself ([selfBundle], its bundle's pattern). An app
    /// that only follows a Direct default is reachable.
    static func policy(_ input: Compiler.Input, selfBundle: String) -> Policy {
        let i = Compiler.gated(input), s = i.setup
        let active = Set(s.activeRoutes(tailnet: i.websiteDomain).map(\.id))
        func runs(_ id: String) -> Bool { id != DIRECT && id != BLOCK && active.contains(id) && !i.blocked.contains(id) }
        let byDefault = s.defaultRoute == DIRECT || runs(s.defaultRoute)
        var refused = Set(s.apps.filter { !runs($0.value) }.keys)
        // Saved, whether its route is in use or not.
        refused.formUnion(s.routes.compactMap { $0.socks5?.proxyApp })
        // An app without a route of its own inside a bundle that has one follows the default.
        if !byDefault { refused.formUnion(Compiler.nestedDefaults(s, i.apps)) }
        let allowed = byDefault ? [] : s.apps.filter { runs($0.value) }.keys.flatMap { i.apps[$0] ?? [] }
        return Policy(byDefault: byDefault, refuse: (refused.flatMap { i.apps[$0] ?? [] } + [i.selfPattern, selfBundle]).sorted(),
                      allow: allowed.sorted())
    }

    /// What the choice was made under, kept beside it in the app: the control server and, as a digest, a pasted key.
    struct Marker: Codable, Equatable, Sendable {
        var server: String?
        var key: String?

        init(_ home: Home) {
            server = home.tsControlUrl
            key = home.tsAuthKey.map { Data(SHA256.hash(data: Data($0.utf8))).base64EncodedString() }
        }

        /// Whether a choice made under this still holds: Reach your tailnet is on, the same server, and no other key
        /// (a key that was used and removed is no other one). Another node is the extension's to see (`Record.noting`).
        func holds(_ home: Home) -> Bool {
            let now = Marker(home)
            return home.tailscale && now.server == server && (now.key == nil || now.key == key)
        }
    }

    /// What has to be true for the way to be open, and what makes it another opening: a new engine watch, another
    /// revision, other rules or another address.
    struct Key: Equatable, Sendable {
        var watch: Int
        var revision: String
        var policy: Policy
        var address: String
    }

    /// One opening per key, as a second would end the connections there are. One more try when the engine itself says
    /// it is shut: not on the first report after an opening, which may be older than it.
    struct Gate: Sendable {
        enum Step: Equatable, Sendable { case keep, close, open(Key) }
        private var opened: Key?
        private var shutReports = 0
        private var retried = false

        mutating func next(_ wanted: Key?) -> Step {
            guard let wanted else {
                defer { self = Gate() }
                return opened == nil ? .keep : .close
            }
            if wanted == opened { return .keep }
            self = Gate(opened: wanted)
            return .open(wanted)
        }

        /// The engine's report: [shut] while Tailscale runs and nothing can get in.
        mutating func report(shut: Bool) -> Step {
            guard shut, let opened, !retried else { return .keep }
            shutReports += 1
            guard shutReports > 1 else { return .keep }
            retried = true
            return .open(opened)
        }

        /// The extension refused or lost this opening: the next change asks again.
        mutating func failed() { self = Gate() }

        /// How long until it is asked again without a change, after [failures] in a row before this one; nil: no more.
        static func again(after failures: Int) -> Duration? { failures < 5 ? .seconds(5 << failures) : nil }
    }

    /// What the switch's line says. It shows the saved choice; only the engine's own report says open.
    enum Shown: Equatable, Sendable {
        case signedOut, reachOff, off, turningOn, turningOff, saveFailed, open(String?), waiting, noAddress, paused, unbraidOff
    }

    static func shown(signedIn: Bool, reach: Bool, choice: Bool, saving: Bool?, failed: Bool, connected: Bool, paused: Bool,
                      running: Bool, engineOpen: Bool, address: String?, opened: Bool) -> Shown {
        if !signedIn { return .signedOut }
        if !reach { return .reachOff }
        if saving == false { return .turningOff }
        if failed { return .saveFailed }
        if saving == true { return .turningOn }
        if !choice { return .off }
        if paused { return .paused }
        if !connected { return .unbraidOff }
        // The engine's report alone, and only for an opening this app made.
        if engineOpen, opened { return .open(address) }
        if running, address == nil { return .noAddress }
        return .waiting
    }
}

/// The words, Android's where the Mac has the same thing.
enum InboundText {
    static let title = "Let devices reach this Mac"
    static let experimental = "This feature is new and experimental."

    static func line(_ s: Inbound.Shown) -> String {
        switch s {
        case .signedOut: "Sign in to Tailscale to use this."
        case .reachOff: "Turn on Reach your tailnet first."
        case .off: "Off · devices in your tailnet can't connect to apps here"
        case .turningOn: "Turning on…"
        case .turningOff: "Turning off…"
        case .saveFailed: "Couldn't save this choice, so it is off for now. If it was on before, it may be on again after a restart."
        case .open: "On · open to the devices your tailnet allows"
        case .waiting: "On · waiting for Tailscale to connect"
        case .noAddress: "On · closed, this Mac has no IPv4 address in your tailnet"
        case .paused: "On · closed while unbraid is paused"
        case .unbraidOff: "On · closed while unbraid is off"
        }
    }

    /// Under the row: always that it is experimental, the rest while the switch is on; the address only while open.
    static func note(on: Bool, address: String?) -> String {
        guard on else { return experimental }
        let how = address.map { "On the other device, enter this address and the port the app shows, for example \($0):8080." }
        return [experimental, how]
            .compactMap { $0 }.joined(separator: " ")
    }

    static let confirmTitle = "Let devices reach this Mac?"
    static let confirm = [
        "Almost every app you run on this Mac that accepts connections can be reached. You can't pick single apps.",
        "Screen Sharing, File Sharing and Remote Login stay closed unless you allow them separately.",
        "Your tailnet's access rules decide which devices can connect. If nobody has changed them, that is usually all of them.",
        "Turning it off closes every incoming connection at once.",
    ]

    static let sharingTitle = "Include Screen Sharing, File Sharing and Remote Login"

    /// [main]: the switch above is on. [blocked]: the rules or the Mac's firewall refuse all three.
    static func sharingLine(main: Bool, on: Bool, blocked: Bool) -> String {
        if !main { return "Turn on Let devices reach this Mac first." }
        if !on { return "Off · your tailnet can't reach these services" }
        return blocked ? "On · closed by your default route or the Mac's firewall" : "On · only services turned on in System Settings"
    }

    static let sharingConfirmTitle = "Let devices reach Screen Sharing, File Sharing and Remote Login?"
    static let sharingConfirm = [
        "Devices your tailnet allows can try to connect. With permission, someone could control your screen, open shared files or run commands on this Mac.",
        "This includes services you turn on later in System Settings. unbraid doesn't turn them on.",
        "macOS usually asks for a user name and password of this Mac. Remote Login can also use a key.",
    ]

    static let helpTitle = "Who can connect, and to what"
    static let help = [
        "In this version, devices connect to this Mac's IPv4 address, not its IPv6 address.",
        "Devices in your tailnet that run Tailscale themselves, if its access rules allow them. People outside your tailnet stay out, even if you shared this Mac with them.",
        "Apps that you run and that accept connections from the network. Apps that only follow a Direct default route can be reached too.",
        "Screen Sharing, File Sharing and Remote Login, if you turn on the switch for them: only the ones that are on in System Settings under General, Sharing, also when you turn one on later. They follow your default route, so with Block as the default they stay closed. Turning off Let devices reach this Mac turns this off too.",
        "Not reachable: anything else run by macOS or another user; apps that only listen to this Mac itself; apps on Block, apps you set to Direct, apps kept offline because their route can't be used, your SOCKS5 proxy app, and unbraid itself. One exception: if one of these apps uses the same port as an app that can be reached, or has just taken over its port, devices your tailnet allows may reach it on that port too.",
        "While the switch is on, every app on this Mac can see the Mac's tailnet address, even apps set to Block or Direct. It stays the same on every network and over time, so an app could recognise the Mac by it.",
        "With the kill switch on, apps on this Mac see incoming Tailscale connections as coming from this Mac itself. Apps that use the connection's address to allow access or keep logs can't tell the devices apart.",
        "Any change to your setup ends the connections that are open.",
        "If a device can't connect, check the Firewall in System Settings under Network. It can refuse what unbraid lets in.",
        "These choices are saved only on this Mac. Signing out of Tailscale or turning off Reach your tailnet turns both off.",
    ]
}
