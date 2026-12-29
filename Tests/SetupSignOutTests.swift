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

    func testLocalTailscaleNameFollowsItsIdentity() {
        func named(enrolled: String? = "node", url: String? = "https://hs.example") -> Setup {
            var s = Setup(routes: [provider("main")], defaultRoute: "main")
            s.home.tailscale = true; s.home.tsControlUrl = url; s.home.tsEnrolled = enrolled
            s.localTailscaleName = "synthetic-node"
            return s
        }
        // Cleared: Tailscale sign-out, start fresh, an accepted change to a different enrolled server.
        var out = named(); out.dropTailscale()
        XCTAssertNil(out.localTailscaleName, "sign-out")
        // Start fresh: StoreTests.testStartFreshForgetsTheLocalTailscaleName runs the real path.
        var moved = named()
        XCTAssertTrue(moved.applyTailscaleCredentials(url: "https://other.example", key: nil, pastedKey: false))
        XCTAssertNil(moved.localTailscaleName, "different enrolled server")
        // Kept: refused change, equivalent server, first login on the default server, profile switch.
        var refused = named()
        refused.routes.append(Route(id: "t", tsExit: "100.64.0.9"))
        XCTAssertFalse(refused.applyTailscaleCredentials(url: "https://other.example", key: nil, pastedKey: false))
        XCTAssertEqual(refused.localTailscaleName, "synthetic-node", "refused change")
        var same = named()
        XCTAssertTrue(same.applyTailscaleCredentials(url: "https://hs.example/", key: nil, pastedKey: false))
        XCTAssertEqual(same.localTailscaleName, "synthetic-node", "equivalent server")
        var first = named(enrolled: nil, url: nil)
        XCTAssertTrue(first.applyTailscaleCredentials(url: nil, key: "synthetic-key", pastedKey: true))
        XCTAssertEqual(first.localTailscaleName, "synthetic-node", "first login staying on the default server")
        var lost = named(enrolled: nil)
        XCTAssertTrue(lost.applyTailscaleCredentials(url: "https://other.example", key: nil, pastedKey: false))
        XCTAssertNil(lost.localTailscaleName, "enrollment marker lost after a login loss, but a server was configured")
        var defaultServer = named(enrolled: "node", url: nil)
        XCTAssertTrue(defaultServer.applyTailscaleCredentials(url: "https://other.example", key: nil, pastedKey: false))
        XCTAssertNil(defaultServer.localTailscaleName, "enrolled on the default server")
        var beforeLogin = named(enrolled: nil, url: nil)
        XCTAssertTrue(beforeLogin.applyTailscaleCredentials(url: "https://other.example", key: nil, pastedKey: false))
        XCTAssertNil(beforeLogin.localTailscaleName, "first login to a custom server")
        var profiles = named()
        profiles.profiles = [Profile(name: "A", defaultRoute: "main", apps: [:], sites: [:]), Profile(name: "B", defaultRoute: "main", apps: [:], sites: [:])]
        profiles.profile = "A"
        XCTAssertTrue(profiles.beginProfileSwitch("B", id: UUID(), running: nil, engine: nil))
        XCTAssertEqual(profiles.localTailscaleName, "synthetic-node", "profile switch")
        // Backup restore keeps the current name: BackupTests covers every restore path.
    }

    func testNetbirdAloneIsSomethingToRouteThrough() {
        var s = Setup(routes: [], defaultRoute: DIRECT)
        XCTAssertFalse(s.hasExit(signedIn: false))
        s.home = Home(nbManagementUrl: "https://management.example.org")
        s.home.netbird = true
        XCTAssertFalse(s.hasExit(signedIn: false), "not signed in yet")
        s.home.nbPrivateKey = Data(repeating: 1, count: 32).base64EncodedString()
        XCTAssertTrue(s.hasExit(signedIn: false))
        s.home.netbird = false
        XCTAssertFalse(s.hasExit(signedIn: false))
        s.routes = [Route(id: "nb", nbExit: "peer-1")]
        XCTAssertTrue(s.hasExit(signedIn: false))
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

    @MainActor
    func testInactiveServerChangeLeavesTheVPNRunning() async {
        var setup = Setup(routes: [provider("main")], defaultRoute: "main")
        setup.home.tsControlUrl = "https://old.example"
        setup.home.tsAuthKey = "old-key"
        setup.home.tsSuffix = "old.example"
        setup.home.tsSuffixConfirmed = true
        let next = "https://new.example"
        var events: [String] = []
        let result = await TailscaleServerChange.whileUnused(
            phase: { .on }, usesTailscale: { false },
            isCurrent: { true }, refuses: { setup.refusesTailscaleServerChange(to: next) },
            erase: { events.append("identity"); return .erased },
            apply: {
                events.append("save")
                return setup.applyTailscaleCredentials(url: next, key: nil, pastedKey: false)
            })
        if result == nil { events.append("full reset") }
        XCTAssertEqual(result, .applied)
        XCTAssertEqual(events, ["identity", "save"])
        XCTAssertEqual(setup.home.tsControlUrl, next)
        XCTAssertNil(setup.home.tsAuthKey)
        XCTAssertNil(setup.home.tsSuffix)
        XCTAssertFalse(setup.tailscale)
        XCTAssertEqual(setup.defaultRoute, "main")
    }

    @MainActor
    func testATailscaleSignOutKeepsTheVPNOnlyWithSomethingLeftToRun() {
        var s = Setup(routes: [provider("main"), Route(id: "exit", tsExit: "node")], defaultRoute: "exit")
        s.home.tailscale = true
        s.dropTailscale()
        XCTAssertTrue(TailscaleSignOut.keepsVPN(phase: .on, rest: s, signedIn: true))
        XCTAssertFalse(TailscaleSignOut.keepsVPN(phase: .on, rest: s, signedIn: false), "nothing to route through")
        for phase in [Snapshot.Phase.off, .connecting, .paused] {
            XCTAssertFalse(TailscaleSignOut.keepsVPN(phase: phase, rest: s, signedIn: true))
        }
        var home = s
        home.home.wg = wg
        XCTAssertTrue(TailscaleSignOut.keepsVPN(phase: .on, rest: home, signedIn: false), "the home tunnel goes on")
    }

    @MainActor
    func testASignOutThatKeepsTheVPNWaitsForTheEngineThenErases() async {
        var asked = 0, waits = 0
        let outcome = await TailscaleSignOut.whileOn(expired: { false }, isCurrent: { true }, mayWait: { true },
                                                     attempt: { asked += 1; return asked == 3 ? .applied : asked == 2 ? .identityUnavailable : nil },
                                                     pause: { waits += 1 })
        XCTAssertEqual(outcome, .erased)
        XCTAssertEqual(asked, 3)
        XCTAssertEqual(waits, 2)
    }

    @MainActor
    func testASignOutTheEngineNeverConfirmsStopsTheVPNToErase() async {
        var asked = 0
        let never = await TailscaleSignOut.whileOn(expired: { asked == 4 }, isCurrent: { true }, mayWait: { true },
                                                   attempt: { asked += 1; return .identityUnavailable }, pause: {})
        XCTAssertEqual(never, .needsStop)
        XCTAssertEqual(asked, 4)

        // The VPN stopped or paused, or Tailscale set up again: not asked any more.
        var on = true
        let stopped = await TailscaleSignOut.whileOn(expired: { false }, isCurrent: { true }, mayWait: { on },
                                                     attempt: { on = false; return nil }, pause: {})
        XCTAssertEqual(stopped, .needsStop)

        var current = true
        let newer = await TailscaleSignOut.whileOn(expired: { false }, isCurrent: { current }, mayWait: { true },
                                                   attempt: { nil }, pause: { current = false })
        XCTAssertEqual(newer, .superseded)
    }

    @MainActor
    func testInactiveServerChangeWithNoEraseReplyRequestsFullReset() async {
        let result = await TailscaleServerChange.whileUnused(
            phase: { .on }, usesTailscale: { false },
            isCurrent: { true }, refuses: { false }, erase: { .init(reply: nil) },
            apply: { XCTFail("The new server must not use the old identity"); return true })
        XCTAssertNil(result)
    }

    @MainActor
    func testActiveTailscaleServerChangeRequestsFullResetEvenIfHomeChanged() async {
        let result = await TailscaleServerChange.whileUnused(
            phase: { .on }, usesTailscale: { true },
            isCurrent: { false }, refuses: { false },
            erase: { XCTFail("The running engine uses Tailscale"); return .refused },
            apply: { XCTFail("The server change needs a full reset"); return true })
        XCTAssertNil(result)
    }

    @MainActor
    func testConnectingOrUnknownEngineRequestsFullReset() async {
        let cases: [(Snapshot.Phase, Bool?)] = [(.connecting, false), (.on, nil)]
        for (phase, usesTailscale) in cases {
            let result = await TailscaleServerChange.whileUnused(
                phase: { phase }, usesTailscale: { usesTailscale },
                isCurrent: { true }, refuses: { false },
                erase: { XCTFail("Only a known unused identity can be erased in place"); return .refused },
                apply: { XCTFail("The server change needs a full reset"); return true })
            XCTAssertNil(result)
        }
    }

    @MainActor
    func testExplicitEraseRefusalWarnsOnlyWhileVPNIsStillOn() async {
        for phaseAfterErase in [Snapshot.Phase.on, .off] {
            var phase = Snapshot.Phase.on
            let result = await TailscaleServerChange.whileUnused(
                phase: { phase }, usesTailscale: { false },
                isCurrent: { phase == .on }, refuses: { false },
                erase: { phase = phaseAfterErase; return .init(reply: ["result": "refused"]) },
                apply: { XCTFail("A refused erase cannot save the new server in place"); return true })
            XCTAssertEqual(result, phaseAfterErase == .on ? .identityUnavailable : nil)
        }
    }

    @MainActor
    func testUnusedIdentityChangeWaitsForProofAndRechecksTheSetup() async {
        for scenario in ["unsupported", "newer edit", "exit before", "exit during", "reload"] {
            var current = true
            var refused = scenario == "exit before"
            var erased = false
            var saved = false
            let result = await TailscaleServerChange.whileUnused(
                phase: { .on }, usesTailscale: { false },
                isCurrent: { current }, refuses: { refused },
                erase: {
                    erased = true
                    if scenario == "newer edit" { current = false }
                    if scenario == "exit during" { refused = true }
                    return scenario == "unsupported" ? .unavailable : .erased
                },
                apply: { saved = scenario != "reload"; return saved })
            XCTAssertEqual(erased, scenario != "exit before", scenario)
            XCTAssertFalse(saved, scenario)
            switch scenario {
            case "unsupported": XCTAssertNil(result)
            case "newer edit", "reload": XCTAssertEqual(result, .superseded)
            default: XCTAssertEqual(result, .refused)
            }
        }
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
    /// A backup brings the exit routes and leaves the server out: the first choice keeps them.
    func testTheFirstServerAfterARestoreKeepsTheExitRoutes() {
        var s = Setup(routes: [Route(id: "t", tsExit: "100.64.0.9")], defaultRoute: "t")
        XCTAssertFalse(s.refusesTailscaleServerChange(to: "https://hs.example"))
        var saved = s
        XCTAssertTrue(saved.applyTailscaleCredentials(url: "https://hs.example", key: nil, pastedKey: false))
        XCTAssertEqual(saved.routes, s.routes)
        XCTAssertTrue(saved.refusesTailscaleServerChange(to: nil), "once chosen, the server holds")
        s.home.tsEnrolled = "node"
        XCTAssertTrue(s.refusesTailscaleServerChange(to: "https://hs.example"))
        s.home.tsEnrolled = nil; s.home.tsAuthKey = "k"
        XCTAssertTrue(s.refusesTailscaleServerChange(to: "https://hs.example"))
        s.home.tsAuthKey = nil; s.home.tsMethod = .key
        XCTAssertTrue(s.refusesTailscaleServerChange(to: "https://hs.example"), "a sign-in that ran out was one")
    }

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

    /// The note under a provider's Sign out counts the same connections as the sign-out itself.
    func testTheSignOutNoteCountsNetbirdAsAConnection() throws {
        let file = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().appending(path: "App/UI/SettingsView.swift")
        let source = try String(contentsOf: file, encoding: .utf8)
        let start = try XCTUnwrap(source.range(of: "private func signOutNote(")), end = try XCTUnwrap(source.range(of: "It's your only connection", range: start.upperBound..<source.endIndex))
        XCTAssertTrue(source[start.upperBound..<end.lowerBound].contains("!s.tailscale && !s.netbird && s.home.wg == nil"))
    }
}
