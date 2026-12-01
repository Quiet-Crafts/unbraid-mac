import XCTest

/// Signing out of one provider keeps the setup; what still counts as something to route through.
final class SetupSignOutTests: XCTestCase {
    private typealias F = ProviderFixtures

    private var wg: WgPeer { WgPeer(name: "Home", privateKey: F.priv, address: ["10.7.0.2/32"], publicKey: F.key, endpoint: "203.0.113.70:51820", allowedIps: ["192.168.1.0/24"]) }
    private func provider(_ id: String) -> Route { Route(id: id, loc: Location(provider: "nord", countryCode: "NL", country: "Netherlands")) }

    func testWhatCountsAsSomethingToRouteThrough() {
        // Signed out of the only provider: its routes and app choices stay, but nothing can carry traffic.
        let kept = Setup(routes: [provider("main")], defaultRoute: "main", apps: ["com.a": "main"])
        XCTAssertFalse(kept.hasExit(signedIn: false))
        XCTAssertTrue(kept.hasExit(signedIn: true))
        var home = kept; home.home.wg = wg
        XCTAssertTrue(home.hasExit(signedIn: false), "the Home WireGuard keeps the app set up")
        var ts = kept; ts.home.tailscale = true
        XCTAssertTrue(ts.hasExit(signedIn: false))
        var saved = kept; saved.servers = [OwnServer(id: "s1", wg: wg)]
        XCTAssertTrue(saved.hasExit(signedIn: false))
        var imported = kept; imported.routes.append(Route(id: "w", wg: wg))
        XCTAssertTrue(imported.hasExit(signedIn: false))
        XCTAssertFalse(Setup(routes: [], defaultRoute: DIRECT).hasExit(signedIn: false))
    }

    func testTailscaleMethodRoundTripsAndClearsOnSignOut() throws {
        for method in ["key", "browser"] {
            let data = Data(#"{"tailscale":true,"tsEnrolled":"node","tsMethod":"\#(method)"}"#.utf8)
            var setup = Setup()
            setup.home = try JSONDecoder().decode(Home.self, from: data)
            let saved = try JSONSerialization.jsonObject(with: JSONEncoder().encode(setup.home)) as? [String: Any]
            XCTAssertEqual(saved?["tsMethod"] as? String, method)
            setup.dropTailscale()
            let signedOut = try JSONSerialization.jsonObject(with: JSONEncoder().encode(setup.home)) as? [String: Any]
            XCTAssertNil(signedOut?["tsMethod"])
        }
        for field in ["", #","tsMethod":"future""#, #","tsMethod":17"#] {
            let data = Data(#"{"tailscale":true,"tsEnrolled":"old"\#(field)}"#.utf8)
            let decoded = try JSONDecoder().decode(Home.self, from: data)
            XCTAssertTrue(decoded.tailscale)
            XCTAssertEqual(decoded.tsEnrolled, "old")
            let saved = try JSONSerialization.jsonObject(with: JSONEncoder().encode(decoded)) as? [String: Any]
            XCTAssertNil(saved?["tsMethod"])
        }
    }

    func testTailscaleSignOutDropsOnlyItsRoutesAndKey() {
        var s = Setup(routes: [provider("main"), Route(id: "t", tsExit: "100.64.0.9", tsName: "exit")], defaultRoute: "t",
                      apps: ["com.a": "t", "com.b": "main", "com.c": DIRECT])
        s.home.tailscale = true; s.home.tsAuthKey = "tskey-auth-x"; s.home.tsControlUrl = "https://hs.example"; s.home.wg = wg
        s.home.tsEnrolled = "id"
        s.dropTailscale()
        XCTAssertEqual(s.routes.map(\.id), ["main"])
        XCTAssertEqual(s.defaultRoute, "main")
        XCTAssertEqual(s.apps, ["com.b": "main", "com.c": DIRECT])
        XCTAssertFalse(s.home.tailscale); XCTAssertNil(s.home.tsAuthKey); XCTAssertNil(s.home.tsEnrolled)
        XCTAssertEqual(s.home.wg, wg, "the Home WireGuard isn't Tailscale's")
        var only = Setup(routes: [Route(id: "t", tsExit: "100.64.0.9")], defaultRoute: "t")
        only.dropTailscale()
        XCTAssertEqual(only.defaultRoute, DIRECT)
    }

    func testImportAfterKeptSignOutTakesOver() {
        // Signing out of the only provider keeps its routes; the next import prunes them and becomes the default.
        var s = Setup(routes: [provider("main")], defaultRoute: "main", apps: ["com.a": "main", "com.b": DIRECT])
        s.addImported("", id: "r1", signedIn: []) { $0.wg = self.wg }
        XCTAssertEqual(s.defaultRoute, "r1")
        XCTAssertEqual(s.apps, ["com.b": DIRECT])
    }

    /// A control-server change would strand this tailnet's exit route: the new server has no node for it, so its apps
    /// leave without the VPN. Refused, and nothing else is looked at.
    func testTailscaleServerChangeIsRefusedWhileAnExitRouteExists() {
        var s = Setup(routes: [provider("main"), Route(id: "t", tsExit: "100.64.0.9", tsName: "exit")], defaultRoute: "main",
                      apps: ["com.a": "t", "com.b": "main"])
        s.home.tailscale = true; s.home.tsControlUrl = "https://hs.example"
        XCTAssertTrue(s.refusesTailscaleServerChange(to: "https://other.example"))
        XCTAssertTrue(s.refusesTailscaleServerChange(to: nil), "Tailscale's own server is another tailnet too")
        XCTAssertFalse(s.refusesTailscaleServerChange(to: "https://hs.example"), "the same server is no change")
        // An unused exit route still points at a node the new tailnet hasn't got.
        var unused = Setup(routes: [provider("main"), Route(id: "t", tsExit: "100.64.0.9")], defaultRoute: "main")
        unused.home.tsControlUrl = "https://hs.example"
        XCTAssertTrue(unused.refusesTailscaleServerChange(to: "https://other.example"))
    }

    /// Exit routes are the setup's own routes, shared by every profile, so one only a saved profile routes through
    /// refuses the change too.
    func testTailscaleServerChangeIsRefusedWithAnExitRouteOnlyASavedProfileUses() {
        var s = Setup(routes: [provider("main"), Route(id: "t", tsExit: "100.64.0.9")], defaultRoute: "main")
        s.home.tsControlUrl = "https://hs.example"
        s.profiles = [Profile(name: "Away", defaultRoute: "t", apps: ["com.a": "t"])]
        XCTAssertTrue(s.refusesTailscaleServerChange(to: "https://other.example"))
    }

    func testTailscaleServerChangeRefusesAnExitAddedWhileLoggingOut() {
        let next = "https://other.example"
        var s = Setup(routes: [provider("main")], defaultRoute: "main")
        s.home.tsControlUrl = "https://hs.example"
        s.home.tsAuthKey = "old-key"
        s.home.tsEnrolled = "old-node"
        s.home.tsMethod = .key
        s.home.tsSuffix = "tail.example"
        s.home.tsSuffixConfirmed = true
        XCTAssertFalse(s.refusesTailscaleServerChange(to: next))

        s.routes.append(Route(id: "t", tsExit: "100.64.0.9"))
        s.profiles = [Profile(name: "Away", defaultRoute: "t", apps: ["com.a": "t"])]
        let beforeCommit = s
        XCTAssertFalse(s.applyTailscaleCredentials(url: next, key: nil, pastedKey: false))
        XCTAssertEqual(s, beforeCommit)
    }

    /// Re-saving the same server is never refused, however it is spelled: one trailing "/" and the case are no change.
    @MainActor
    func testTailscaleRefusalKeepsOrRestoresVpn() async {
        let old = "https://old.example"
        let new = "https://new.example"
        for (addedBeforeStop, wasOn, expected) in [(true, true, []), (false, true, ["stop", "connect"]),
                                                   (false, false, ["stop"])] {
            var setup = Setup()
            setup.home.tsControlUrl = old
            let exit = Route(id: "exit", loc: Location(provider: "tailscale"), tsExit: "node")
            if addedBeforeStop { setup.routes.append(exit) }
            var events: [String] = []
            let outcome = await TailscaleServerChange.afterLogout(
                isCurrent: { true },
                refuses: { setup.refusesTailscaleServerChange(to: new) },
                stop: { events.append("stop"); setup.routes.append(exit) },
                apply: { setup.applyTailscaleCredentials(url: new, key: nil, pastedKey: false) },
                reconnect: wasOn ? { events.append("connect"); XCTAssertEqual(setup.home.tsControlUrl, old) } : nil
            )
            XCTAssertEqual(outcome, .refused)
            XCTAssertEqual(setup.home.tsControlUrl, old)
            XCTAssertEqual(events, expected)
        }
    }

    func testTailscaleServerChangeToTheSameServerWithATrailingSlashIsAllowed() {
        var s = Setup(routes: [provider("main"), Route(id: "t", tsExit: "100.64.0.9")], defaultRoute: "main")
        s.home.tsControlUrl = "https://hs.example"
        XCTAssertFalse(s.refusesTailscaleServerChange(to: "https://hs.example/"))
        XCTAssertFalse(s.refusesTailscaleServerChange(to: "HTTPS://HS.Example"))
        XCTAssertTrue(s.refusesTailscaleServerChange(to: "https://other.example"))
    }

    /// The refusal and the saved key go by one rule (`TsLogin.sameServer`): re-saving the same server with a trailing
    /// "/" is neither refused nor a new node, so the key stays.
    func testTheSameServerIsRefusedAndItsKeyKeptByTheSameRule() {
        var s = Setup(routes: [provider("main"), Route(id: "t", tsExit: "100.64.0.9")], defaultRoute: "main")
        s.home.tsControlUrl = "https://hs.example"; s.home.tsAuthKey = "k"
        for typed in ["https://hs.example", "https://hs.example/", "HTTPS://HS.Example/"] {
            let url = TsLogin.controlUrl(typed)
            XCTAssertFalse(s.refusesTailscaleServerChange(to: url), typed)
            XCTAssertNil(TsLogin.change(url: s.home.tsControlUrl, key: s.home.tsAuthKey, to: url, authKey: nil), "no logout: \(typed)")
        }
        let other = TsLogin.controlUrl("https://other.example")
        XCTAssertTrue(s.refusesTailscaleServerChange(to: other), "another tailnet's exit nodes aren't here")
        XCTAssertNotNil(TsLogin.change(url: s.home.tsControlUrl, key: s.home.tsAuthKey, to: other, authKey: nil), "a new node logs out")
    }

    /// With no exit route there is nothing to strand: Reach your tailnet alone can move to another server.
    func testTailscaleServerChangeWithNoExitRouteIsAllowed() {
        var s = Setup(routes: [provider("main")], defaultRoute: "main", apps: ["com.a": "main"])
        s.home.tailscale = true; s.home.tsControlUrl = "https://hs.example"
        XCTAssertFalse(s.refusesTailscaleServerChange(to: "https://other.example"))
        var t = Setup(routes: [Route(id: "t", tsExit: "100.64.0.9")], defaultRoute: "t")
        XCTAssertFalse(t.refusesTailscaleServerChange(to: nil), "Tailscale's own server either way is no change")
    }

    /// An exit route no app uses still means a node in a tailnet: logged out with the rest, though the engine doesn't run it.
    func testTailscaleCountsAsSetUpWithAnUnusedExitRoute() {
        var s = Setup(routes: [Route(id: "main", loc: Location(provider: "mullvad")), Route(id: "ts", tsExit: "100.64.0.9")], defaultRoute: "main")
        XCTAssertFalse(s.tailscale)
        XCTAssertTrue(s.tailscaleConfigured)
        s.dropTailscale()
        XCTAssertFalse(s.tailscaleConfigured)
        var home = Setup(); home.home.tailscale = true
        XCTAssertTrue(home.tailscaleConfigured)
        XCTAssertFalse(Setup().tailscaleConfigured)
    }
}
