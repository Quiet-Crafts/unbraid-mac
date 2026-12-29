import CryptoKit
import Foundation

nonisolated enum NbTexts {
    static let title = "NetBird"
    static let symbol = "point.3.connected.trianglepath.dotted"
    static let providerCaption = "Use NetBird cloud or your own server"
    static let homeAccess = "Through NetBird"
    static let reach = "Reach your NetBird network"
    static let server = "Server"
    static let devices = "Devices"
    static let deviceNames = "Device names"
    static let exitNodes = "Exit nodes"
    static let macName = "This Mac’s name"
    static let change = "Change…"
    static let changeServer = "Change NetBird server"
    static let changeName = "Change this Mac’s NetBird name"
    static let signIn = "Sign In…"
    static let browserAction = "Sign in with your browser"
    static let useKey = "Use a setup key"
    static func offersKey(after error: String) -> Bool {
        error == NbSignIn.said("doesn't offer browser sign-in") || error == refusedKey
    }

    static func canSaveDeviceName(_ raw: String, original: String?) -> Bool {
        deviceName(raw).map { $0 != original } == true
    }
    static let signInTitle = "Sign in to NetBird"
    static let keyTitle = "Sign in with a setup key"
    static let keyLabel = "Setup key"
    static let keyPrompt = "Paste the key"
    static let keyFooter = "Where to get one: NetBird dashboard › Setup Keys. On your own server, ask whoever runs it. A one-off key is enough."
    static let keyAlreadySaved = "This key is saved already. To try it once more, disconnect and connect again."
    static let signingIn = "Getting the sign-in page…"
    static let waitingForBrowser = "Waiting for your browser"
    static let browserDirect = "This browser connects directly until then."
    static let signInCode = "SIGN-IN CODE"
    static let openAgain = "Open the page again"
    static let cancelSignIn = "Cancel sign-in"
    static let cancel = "Cancel"
    static let close = "Close"
    static let save = "Save"
    static let open = "Open"
    static let ok = "OK"
    static let allow = "Allow"
    static let connect = "Connect"
    static let signOut = "Sign out"
    static let signOutQuestion = "Sign out of NetBird?"
    static let signOutWarning = "NetBird exit routes and their website rules are removed. Their apps follow the default route. This Mac is removed from your NetBird network."
    static let trustQuestion = "Open this sign-in link?"
    static let invalidLinkTitle = "Sign-in link not opened"
    static let invalidLinkMessage = "Your NetBird server sent a sign-in link that isn't a secure web address, so unbraid won't open it."
    static let directMessage = "Until sign-in, for up to 10 minutes, this browser uses your own IP. Website and local name rules still apply. In every app, the sign-in host and NetBird server bypass this exit, even with a website rule. Block still applies."
    static let serverIntro = "Where this Mac signs in."
    static let official = "The official service"
    static let ownServer = "My own server"
    static let ownServerCaption = "NetBird running on your own server"
    static let serverAddress = "Server address"
    static let serverPrompt = "https://netbird.example.com"
    static let serverHint = "The full https:// address. Ask whoever runs the server."
    static let invalidServer = "Use a full https:// address, without a path"
    static let forgetKey = "Changing the server forgets the key you saved."
    static let dropRoutes = "Routes through the old server's exit nodes are removed; their apps follow the default route."
    static let editorExpired = "Sign-in changed. Close this sheet and open it again."
    static let nameLabel = "Name"
    static let namePrompt = "e.g. my-mac"
    static let nameHint = "Letters, digits and hyphens, up to 63"
    static let nameReset = "Use unbraid"
    static let nameNote = "Shown in your NetBird network. Once signed in, it is changed in the NetBird dashboard."
    static let devicesNote = "NetBird links to a device when you first use it. Until then it shows Not connected."
    static let deviceDNS = "NetBird name"
    static let thisMac = "This Mac"
    static let searchDevices = "Search devices"
    static let noDevices = "No other devices"
    static let noAddresses = "No addresses available"
    static let unknownDevice = "Unknown device"
    static let deviceUnavailable = "Device unavailable"
    static let ipv4 = "IPv4 address"
    static let ipv6 = "IPv6 address"
    static let signedInFooter = "This feature is new and experimental. To send apps’ internet through one of your devices, choose it as a route’s exit node in Routes. Not possible yet: networks shared by website name or with public addresses, and reaching this Mac from your other devices."
    static let signedOutFooter = "This feature is new and experimental. It connects this Mac to your own devices and networks. If you run your own NetBird, change the server first. A setup key works with any server; browser sign-in works if your server offers it."
    static let localNamesRoute = "local-names/netbird"
    private static let signInNeeded = "Sign-in needed"
    private static let retrying = "Can't reach its server yet, trying again"
    private static let refusedKey = "The server refused this setup key"

    struct Row: Equatable {
        let title: String
        let caption: String
    }

    struct Page {
        let setup: Setup
        let on: Bool
        let status: NbStatus?

        private var home: Home { setup.home }
        var refused: Bool {
            (on && status?.needsLogin == true) || (home.nbRefused && (!on || status?.registered != true))
        }
        var failed: Bool { on && status?.state == "failed" }
        var signedIn: Bool { home.netbirdReady && home.nbSetupKey == nil && !home.nbNew && !refused }
        var showEditors: Bool { !signedIn || failed }
        var showReach: Bool { home.netbird || home.netbirdReady }
        var showDevices: Bool { signedIn && home.netbird && !failed }
        var showLocalNames: Bool { signedIn || home.nbSetupKey != nil }
        var showKey: Bool { home.nbBrowserSignIn == nil }
        var showSignOut: Bool { home.netbird || home.netbirdReady }
        var confirmSignOut: Bool { home.netbirdReady }
        var footer: String { signedIn || home.nbSetupKey != nil ? signedInFooter : signedOutFooter }
        var exitOnly: Bool { !home.netbird && setup.nbExit != nil }
        var overview: String { NbTexts.overview(reach: home.netbird, exitOnly: exitOnly, ready: home.netbirdReady, status: statusLine) }
        var statusLine: String { NbTexts.status(ready: home.netbirdReady && !refused, on: on, status) }
        var reachCaption: String {
            if home.netbird || failed || refused { return statusLine }
            return exitOnly ? "Off · NetBird still runs for your exit-node route" : "Peers and their networks, from apps routed through unbraid"
        }
        var account: Row? {
            if failed { return nil }
            let server = serverName(home.nbManagementUrl)
            if home.nbSetupKey != nil {
                return .init(title: "Setup key saved", caption: keyWait(setup) ?? "Signs in to \(server) when unbraid connects")
            }
            guard signedIn else { return nil }
            return home.nbBrowserSignIn != nil ? .init(title: "Signed in with your browser", caption: server)
                : .init(title: "Signed in with a setup key", caption: "\(server) · the key was erased after sign-in")
        }
        var browser: Row { browserRow(error: nil) }
        func browserRow(error: String?) -> Row {
            let failedKey = home.nbSetupKey != nil && failed && connectionReason(status?.error) == refusedKey
            return .init(title: refused && home.netbirdReady && !home.nbNew ? "Sign in again with your browser" : browserAction,
                         caption: error ?? (failedKey ? refusedKey : "Opens the sign-in page of \(serverName(home.nbManagementUrl))"))
        }
        var key: Row { .init(title: home.netbirdReady ? "Use another setup key" : keyTitle, caption: "No browser: paste a key") }
        var name: String { "\(home.nbHost ?? titleForDefaultName) · the name it gets in your NetBird network" }
        var signOutRefusal: String? { NbSignIn.signOutRefusal(setup) }
        var signOutRow: Row {
            .init(title: confirmSignOut ? "Sign Out of NetBird…" : "Stop using NetBird", caption: signOutRefusal ??
                  (confirmSignOut ? "Its exit routes are removed; their apps follow the default route."
                   + (home.nbNew ? "" : " Sign out to change the server or this Mac’s name.") : "Not signed in"))
        }
    }

    static func status(ready: Bool, on: Bool, _ status: NbStatus?) -> String {
        if on, status?.state == "failed", status?.needsLogin != true {
            if status?.error?.contains("certificate not trusted") == true { return NbSignIn.said(status?.error) }
            let reason = connectionReason(status?.error)
            if reason == refusedKey || reason.hasPrefix("NetBird stopped") { return reason }
            return "Couldn't connect: \(reason.isEmpty ? "unknown error" : reason)"
        }
        if !ready || status?.needsLogin == true { return signInNeeded }
        if !on { return "Connects with unbraid" }
        if status?.untrusted == true { return NbSignIn.said(status?.error) }
        if status?.retrying == true { return retrying }
        if status?.running == true { return status?.management == true ? "Connected" : "Connected · management server unreachable" }
        return "Starting"
    }

    private static func connectionReason(_ error: String?) -> String {
        var reason = error?.components(separatedBy: "desc = ").last ?? ""
        if reason.hasPrefix("sign in: ") { reason.removeFirst("sign in: ".count) }
        reason = Redact.clean(reason.trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: ":")))
        // The engine's own words, shared with the Android app.
        return reason.contains(#/setup key (is|was|has) /#) ? refusedKey : reason.replacing("this phone", with: "this Mac")
    }

    static func overview(reach: Bool, exitOnly: Bool, ready: Bool, status: String) -> String {
        if reach { return status }
        if exitOnly { return "Exit node only · \(status)" }
        return ready ? "Off" : "Not signed in"
    }

    enum BrowserStage: Equatable {
        case goingToServer, waiting(String?), code(String, String), failed(String)

        init(page: URL?, opened: Bool, code: String, browserOut: Bool, error: String?) {
            if let error { self = .failed(error) }
            else if page == nil || !opened { self = .goingToServer }
            else if code.isEmpty { self = .waiting(browserOut ? browserDirect : nil) }
            else { self = .code(code, codeNote(browserOut: browserOut)) }
        }
    }

    enum LinkCheck: Equatable {
        case open, ask(String), refuse
    }

    static func checkLink(_ raw: String, server: String?) -> LinkCheck {
        guard let page = NbSignIn.page(raw), let destination = page.host?.lowercased() else { return .refuse }
        let host = destination.trimmingCharacters(in: CharacterSet(charactersIn: "."))
        if serverChanges(server, nil) {
            if let base = server.flatMap(NbSignIn.page), base.host?.lowercased() == destination,
               (base.port ?? 443) == (page.port ?? 443) { return .open }
        } else if host == "netbird.io" || host.hasSuffix(".netbird.io") {
            return .open
        }
        return .ask(page.port.map { "\(destination):\($0)" } ?? destination)
    }

    static func codeNote(browserOut: Bool) -> String {
        "If the page asks for a code, enter this one. If it shows a different code, cancel the sign-in."
        + (browserOut ? " Your browser connects directly until you’re signed in." : "")
    }

    static func codeSpeech(_ code: String) -> String { code.map(String.init).joined(separator: " ") }
    static func trustMessage(_ host: String) -> String { "Your NetBird server sent a sign-in link to \(host). Open it only if you trust that address." }
    static func directQuestion(_ browser: String) -> String { "Let \(browser) connect directly?" }

    static func deviceWait(ready: Bool, phase: Snapshot.Phase, _ status: NbStatus?) -> String {
        if !ready || status?.needsLogin == true { return "Sign in to NetBird first" }
        if canConnectDevices(phase) { return "Connect to load devices" }
        if status?.untrusted == true || status?.error?.contains("certificate not trusted") == true { return NbSignIn.said(status?.error) }
        if status?.state == "failed" { return "NetBird couldn’t connect" }
        if status?.retrying == true { return "NetBird can’t reach its server yet, trying again" }
        return "Waiting for NetBird…"
    }

    static func canConnectDevices(_ phase: Snapshot.Phase) -> Bool { phase == .off || phase == .paused }

    static func devices(_ directory: NbStatus.Directory?, on: Bool) -> String {
        guard let directory else { return on ? "Waiting for NetBird" : "Connect to see them" }
        let others = directory.peers.count
        if others == 0 { return "This Mac only" }
        return "This Mac and \(others) \(others == 1 ? "other" : "others") · \(directory.peers.count(where: \.online)) connected"
    }

    static func peerCount(_ matched: Int, total: Int) -> String {
        matched == total ? "\(total) other \(total == 1 ? "device" : "devices")" : "\(matched) of \(total) other devices"
    }

    static func peerName(_ device: NbStatus.Device) -> String { device.name.isEmpty ? unknownDevice : device.name }

    static func matches(_ device: NbStatus.Device, query: String) -> Bool {
        let query = query.trimmingCharacters(in: .whitespacesAndNewlines)
        return query.isEmpty || ([peerName(device), device.dns, device.ip, device.ipv6].compactMap { $0 })
            .contains { $0.localizedCaseInsensitiveContains(query) }
    }

    static func details(_ device: NbStatus.Device) -> [Row] {
        [(deviceDNS, device.dns), (ipv4, device.ip), (ipv6, device.ipv6)].compactMap { label, value in
            value.flatMap { $0.isEmpty ? nil : Row(title: label, caption: $0) }
        }
    }

    static func domain(_ name: String, enabled: Bool, reach: Bool = true) -> Row {
        let ending = "answers every lookup for names ending in \(name)"
        let caption = if !reach { "Not used while Reach your NetBird network is off" }
            else if enabled { "On · your NetBird server \(ending)" }
            else { "Off · turn on to reach your devices by name. Your NetBird server then \(ending)" }
        return .init(title: "Device names under \(name)", caption: caption)
    }

    static func exitCaption(_ node: NbStatus.ExitNode, routes: [Route]) -> String {
        let used = routes.count { $0.nbExit == node.id }
        let id = node.label == node.id ? "" : "\(node.id) · "
        return "\(node.online ? "Connected" : "Not connected") · \(id)" + (used == 0 ? "not used" : "used by \(used) \(used == 1 ? "route" : "routes")")
    }

    static func keyWait(_ setup: Setup) -> String? {
        guard !setup.home.netbird else { return nil }
        if setup.home.nbRefused { return "To sign in, turn on “Reach your NetBird network”." }
        guard setup.home.netbirdReady, !setup.activeRoutes.contains(where: { $0.nbExit != nil && $0.via == nil }) else { return nil }
        return "To sign in, turn on “Reach your NetBird network” or use a NetBird exit route."
    }

    static func keySheet(_ setup: Setup, on: Bool) -> (intro: String, detail: String, action: String) {
        let name = serverName(setup.home.nbManagementUrl), wait = keyWait(setup)
        let intro = wait.map { "The key is saved for \(name). \($0)" }
            ?? ("Signs in to \(name)." + (on ? "" : " unbraid is off, so the key is saved and used when it connects."))
        let detail = setup.home.netbirdReady ? "Reach your NetBird network stays \(setup.home.netbird ? "on" : "off")."
            : "Saving your first key turns on Reach your NetBird network."
        return (intro, detail, !on || wait != nil ? "Save key" : "Sign in")
    }

    static func setupKey(_ raw: String) -> String? {
        let key = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return key.isEmpty ? nil : key
    }

    static func savingKey(_ key: String, in home: Home, privateKey: String) -> Home {
        var next = home
        next.netbird = home.netbird || !home.netbirdReady
        next.nbManagementUrl = home.nbManagementUrl ?? NbSignIn.cloud
        next.nbPrivateKey = home.nbPrivateKey ?? privateKey
        next.nbSetupKey = key
        next.nbNew = home.nbNew || !home.netbirdReady
        return next
    }

    static let titleForDefaultName = "unbraid"
    static func deviceName(_ raw: String) -> String? { TsLogin.deviceName(raw) }
    static func canEdit(_ home: Home) -> Bool { !home.netbirdReady || home.nbNew }

    static func serverChanges(_ next: String?, _ current: String?) -> Bool {
        func normalized(_ value: String?) -> String {
            (value ?? NbSignIn.cloud).trimmingCharacters(in: CharacterSet(charactersIn: "/")).lowercased()
        }
        return normalized(next) != normalized(current)
    }

    static func serverName(_ value: String?) -> String {
        guard serverChanges(value, nil), let value else { return title }
        return URLComponents(string: value)?.host ?? value
    }

    struct EditContext: Equatable {
        private let server: String?
        private let account: String?
        private let keyProof: SHA256.Digest?
        private let browser: Int64?
        private let new: Bool

        init(_ home: Home) {
            server = home.nbManagementUrl
            account = home.nbAccount
            keyProof = home.nbSetupKey.map { SHA256.hash(data: Data($0.utf8)) }
            browser = home.nbBrowserSignIn
            new = home.nbNew
        }

        func matches(_ home: Home) -> Bool { self == Self(home) }
    }

    struct ServerChange {
        let next: String?
        let changes: Bool
        let forgetsKey: Bool
        let dropsRoutes: Bool
        let refusal: String?

        init(next: String?, setup: Setup) {
            self.next = next
            changes = serverChanges(next, setup.home.nbManagementUrl)
            forgetsKey = changes && setup.home.nbSetupKey != nil
            dropsRoutes = changes && setup.home.netbirdReady && setup.routes.contains { $0.nbExit != nil }
            refusal = dropsRoutes ? NbSignIn.signOutRefusal(setup) : nil
        }

        func applying(to setup: Setup) -> Setup {
            guard canEdit(setup.home), refusal == nil, changes else { return setup }
            var result = setup
            if dropsRoutes { NbSignIn.dropAccount(&result) }
            var home = setup.home.nbServer(next ?? (setup.home.nbNew ? NbSignIn.cloud : nil))
            home.nbBrowserSignIn = nil
            home.nbDns = []
            home.nbSignInHost = nil
            home.nbSignInApp = nil
            result.home = home
            return result
        }
    }
}
