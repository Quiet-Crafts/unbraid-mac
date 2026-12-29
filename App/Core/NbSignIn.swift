import Foundation

/// The account changes and words shared by NetBird's browser sign-in and sign-out.
nonisolated enum NbSignIn {
    static let cloud = "https://api.netbird.io"
    static let unavailable = "NetBird is unavailable."
    static let leaving = "Signing out of NetBird. Try again in a moment."

    static func startRefusal(allowed: Bool, signingOut: Bool, wipePending: Bool) -> String? {
        if signingOut { return leaving }
        return allowed && !wipePending ? nil : unavailable
    }

    static func preparingFirstSetup(_ setup: Setup, noProviders: Bool) -> Setup {
        guard noProviders, !setup.home.netbirdReady else { return setup }
        // As Android. A default chosen again, or used with a provider since signed out, is a choice: it never becomes Direct.
        let fresh = Setup()
        guard setup.pristine, setup.routes == fresh.routes, setup.defaultRoute == fresh.defaultRoute, setup.apps.isEmpty,
              setup.sites.isEmpty, setup.profiles.isEmpty else { return setup }
        var next = setup
        next.routes = []
        next.defaultRoute = DIRECT
        next.pristine = false
        return next
    }

    static func routeChangeRefusal(from before: Setup, to next: Setup, signingOut: Bool) -> String? {
        guard signingOut else { return nil }
        let exits = next.routes.filter { $0.nbExit != nil }
        if exits.contains(where: { before.route($0.id)?.nbExit != $0.nbExit }) { return leaving }
        let ids = Set(exits.map(\.id))
        func assigned(_ old: [String: String], _ new: [String: String]) -> Bool {
            new.contains { key, id in ids.contains(id) && old[key] != id }
        }
        if (before.defaultRoute != next.defaultRoute && ids.contains(next.defaultRoute)) ||
            assigned(before.apps, next.apps) || assigned(before.sites, next.sites) { return leaving }
        for profile in next.profiles {
            let old = before.profiles.first { $0.name == profile.name }
            if (old?.defaultRoute != profile.defaultRoute && ids.contains(profile.defaultRoute)) ||
                assigned(old?.apps ?? [:], profile.apps) || assigned(old?.sites ?? [:], profile.sites) { return leaving }
        }
        return nil
    }
    static let left = "Couldn't remove this Mac from your NetBird network. Remove it in the NetBird dashboard."
    static func refusedServer(_ text: String) -> String {
        let url = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if url.lowercased().hasPrefix("https://") { return "Use a full https:// address, without a path" }
        return "This server's address doesn't start with https://. Change it first."
    }

    static func signOutRefusal(_ s: Setup) -> String? {
        let exits = Set(s.routes.filter { $0.nbExit != nil }.map(\.id))
        if exits.contains(s.defaultRoute) { return "NetBird carries your default route. Choose another default route first." }
        let profiles = s.profiles.filter { exits.contains($0.defaultRoute) }.map(\.name)
        guard !profiles.isEmpty else { return nil }
        return "NetBird carries the default route of \(profiles.joined(separator: ", ")). Choose another default route there first."
    }

    static func dropAccount(_ s: inout Setup) {
        let exits = Set(s.routes.filter { $0.nbExit != nil }.map(\.id))
        s.routes.removeAll { exits.contains($0.id) }
        s.apps = s.apps.filter { !exits.contains($0.value) }
        s.sites = s.sites.filter { !exits.contains($0.value) }
        if exits.contains(s.defaultRoute) { s.defaultRoute = s.nextDefault }
        s.tidyProfiles()
        let server = s.home.nbManagementUrl
        s.home = s.home.withoutNetbird()
        s.home.nbManagementUrl = server
    }

    static func finishSignOut(_ s: inout Setup, was: Home, result: Bool?) -> String? {
        guard same(was, s.home), was.nbAccount == s.home.nbAccount else { return nil }
        if let refusal = signOutRefusal(s) { return refusal }
        dropAccount(&s)
        return signOutWarning(result, was: was)
    }

    static func signOutWarning(_ result: Bool?, was: Home) -> String? {
        guard result != true, !was.nbNew else { return nil }
        return result == nil ? unavailable + " " + left : left
    }

    static func server(_ text: String) -> String? { NetbirdRequest.server(text) }

    static func page(_ text: String) -> URL? {
        guard text.utf8.count <= 8_192, !text.contains("\\"),
              text.rangeOfCharacter(from: .whitespacesAndNewlines.union(.controlCharacters)) == nil,
              var parts = URLComponents(string: text), parts.scheme?.lowercased() == "https",
              let host = parts.percentEncodedHost, !host.isEmpty, !host.contains("%"),
              parts.user == nil, parts.password == nil, parts.port.map({ (1...65_535).contains($0) }) ?? true else { return nil }
        parts.scheme = "https"
        return parts.url
    }

    /// Whether the sign-in page can't be reached yet: a NetBird exit runs, and it waits for this sign-in.
    static func cutOff(phase: Snapshot.Phase, running: Setup?) -> Bool { phase == .on && running?.nbExit != nil }

    static func pageReady(phase: Snapshot.Phase, running: Setup?, host: String) -> Bool {
        if phase == .off || phase == .paused { return true }
        guard phase == .on, let running else { return false }
        return running.nbExit == nil || running.home.nbSignInHost == host
    }

    static func same(_ began: Home, _ now: Home) -> Bool {
        (now.nbManagementUrl ?? cloud) == (began.nbManagementUrl ?? cloud) && now.nbPrivateKey == began.nbPrivateKey
    }

    static func wayOut(_ began: Home?, _ now: Home, host: String?, app: String? = nil) -> Home {
        var result = now
        let current = began.map { same($0, now) } == true
        result.nbSignInHost = current ? host : nil
        result.nbSignInApp = current ? app : nil
        return result
    }

    static func signedIn(_ began: Home, _ now: Home, key: String, at: Int64) -> Home {
        var result = wayOut(began, now, host: nil)
        guard same(began, now) else { return result }
        result.netbird = now.netbird || !now.netbirdReady
        result.nbManagementUrl = began.nbManagementUrl ?? cloud
        result.nbPrivateKey = key
        if result.nbAccount != began.nbAccount { result.nbDns = []; result.nbFilter = nil }
        result.nbSetupKey = nil
        result.nbNew = false
        result.nbRefused = false
        result.nbBrowserSignIn = at == now.nbBrowserSignIn ? at + 1 : at
        return result
    }

    static func said(_ category: NetbirdSignInWire.Failure) -> String {
        switch category {
        case .unsupported: "This server doesn't offer browser sign-in. Use a setup key."
        case .differentUser: "This Mac belongs to another NetBird user. Sign out of NetBird first."
        case .expired: "The sign-in page expired. Start again."
        case .needsHTTPS: "This server's sign-in provider doesn't use HTTPS. Ask whoever runs the server to turn it on."
        case .untrustedCertificate: "This server's certificate isn't trusted. unbraid needs one from a public certificate authority."
        case .unreachable: "Couldn't reach the server. Check its address and your connection."
        case .refusedKey: "Couldn't sign in: the server refused this setup key"
        case .other: "Couldn't sign in"
        }
    }

    static func said(_ error: String?) -> String {
        let failure = said(.other)
        guard let error else { return failure }
        let category = NetbirdSignInWire.Failure(error)
        if category != .other { return said(category) }
        var reason = error.components(separatedBy: "desc = ").last ?? error
        if reason.hasPrefix("sign in:") { reason.removeFirst("sign in:".count) }
        reason = Redact.clean(reason.trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: ":")))
        return reason.isEmpty ? failure : "\(failure): \(reason)"
    }
}
