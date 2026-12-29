import XCTest

final class TsLoginTests: XCTestCase {
    func testAccountChangesKeepThisMacsNetbird() {
        let live = Home(netbird: true, nbManagementUrl: "https://example.org", nbSetupKey: "fixture-enrolment",
                        nbNew: true, nbPrivateKey: "fixture-device", nbBrowserSignIn: 123,
                        nbSignInHost: "login.example.org", nbSignInApp: "org.example.browser", nbHost: "example-device",
                        nbSuffixAllowed: "lab.example.org", nbDns: [.init(names: "lab.example.org", servers: [], applies: true)],
                        nbRefused: true, nbFilter: "192.0.2.53")
        var stale = Home(tailscale: true, tsAuthKey: "fixture-tailscale", nbManagementUrl: "https://old.example.org")
        stale.nbPrivateKey = "fixture-stale"
        let first = TsAccount(id: "", login: "fixture-first")
        let second = TsAccount(id: "abcd1234", home: stale)
        let mesh = Route(id: "nb", nbExit: "example-exit")
        var setup = Setup(routes: [mesh], defaultRoute: mesh.id, home: live)
        setup.home.tailscale = true
        setup.prefs.netbirdDns = false
        var list = TsAccounts(entries: [first, second])
        let change = list.prepare(second, in: setup, current: first)
        var switched = change.after
        XCTAssertEqual(switched.home.tsAuthKey, stale.tsAuthKey)
        var expectedTailscale = second.home.withoutNetbird()
        expectedTailscale.tsAccount = second.id
        XCTAssertEqual(switched.home.withoutNetbird(), expectedTailscale)
        XCTAssertEqual(switched.home.nbPrivateKey, live.nbPrivateKey)
        XCTAssertEqual(list.entries.first?.home, list.entries.first?.home.withoutNetbird())
        XCTAssertEqual(list.entries.last?.home, list.entries.last?.home.withoutNetbird())
        switched.home.tsAccount = nil; switched.dropTailscale()
        XCTAssertEqual(switched.home, live)
        XCTAssertEqual(switched.routes, [mesh])
        XCTAssertFalse(switched.prefs.netbirdDns)

        let addition = list.prepare(TsAccount(id: "bbbb1234"), in: setup, current: first)
        var adding = addition.after
        XCTAssertEqual(adding.home.nbDns, live.nbDns)
        adding.home.nbHost = "renamed-device"
        addition.rollback(&adding)
        var expected = setup.home
        expected.nbHost = "renamed-device"
        XCTAssertEqual(adding.home, expected)
        list.entries.removeAll { $0.id == second.id }
        list.clearLabel(first.id, home: adding.home)
        XCTAssertEqual(list.entries.first?.home, list.entries.first?.home.withoutNetbird())
    }
    /// The browser let out for a sign-in goes back at whatever comes first.
    func testTheSignInBrowserGoesBackAtTheFirstEnd() {
        let yes = Date(timeIntervalSince1970: 1_800_000_000)
        var s = Setup(routes: [Route(id: "ts", tsExit: "100.64.0.9"), Route(id: "nl")], defaultRoute: DIRECT)
        s.apps["com.browser"] = "ts"
        s.home.tsAccount = "abcd1234"
        let out = TsLogin.SignInBrowser(name: "Browser", rule: .init(app: "com.browser", patterns: ["^/x"]), account: "abcd1234", since: yes)
        func stands(_ s: Setup, _ phase: Snapshot.Phase = .on, _ status: TailscaleStatus? = .signInNeeded, after: TimeInterval = 5) -> Bool {
            out.stands(s, phase: phase, status: status, now: yes.addingTimeInterval(after))
        }
        XCTAssertTrue(stands(s))
        // While the engine starts again it says nothing, or that it starts.
        for status in [nil, .starting, .unknown, .stopped] as [TailscaleStatus?] { XCTAssertTrue(stands(s, .on, status)) }
        XCTAssertTrue(stands(s, .connecting, nil))
        XCTAssertTrue(stands(s, after: 599))
        XCTAssertFalse(stands(s, after: 600), "Ten minutes")
        XCTAssertFalse(stands(s, after: 90_000), "The Mac slept")
        XCTAssertFalse(stands(s, after: -1), "The clock was set back")
        XCTAssertFalse(stands(s, .on, .connected))
        XCTAssertFalse(stands(s, .on, .awaitingApproval))
        XCTAssertFalse(stands(s, .off, nil))
        XCTAssertFalse(stands(s, .paused, nil))
        var other = s; other.home.tsAccount = nil
        XCTAssertFalse(stands(other), "Another account")
        for route in ["nl", BLOCK, DIRECT] { other = s; other.apps["com.browser"] = route; XCTAssertFalse(stands(other), route) }
        other = s; other.apps["com.browser"] = nil
        XCTAssertFalse(stands(other), "On the default route now")
        other.defaultRoute = "ts"
        XCTAssertTrue(stands(other))
    }

    func testAnAccountThatWaitsForApprovalIsKept() {
        var waiting = TsAccount(id: "abcd1234"), list = TsAccounts()
        list.adding = ""
        list.put(waiting)
        XCTAssertEqual(list.recovery(current: waiting, on: true, status: "NeedsMachineAuth"), .finish)
        // Refused, with the engine still on the account before.
        XCTAssertEqual(list.recovery(current: waiting, on: true, status: ""), .undo(waiting.id))
        waiting.pending = true
        XCTAssertEqual(list.recovery(current: waiting, on: false, status: nil), .finish)
        // Cancelled, and only its erase was still to come.
        XCTAssertEqual(list.recovery(current: waiting, on: true, status: "Running", erasing: true), .undo(waiting.id))
        // Another account may be used meanwhile.
        var setup = Setup()
        setup.home.tailscale = true
        setup.home.tsAccount = waiting.id
        _ = list.prepare(TsAccount(id: ""), in: setup, current: waiting)
        XCTAssertTrue(list.entries.contains { $0.id == waiting.id })
    }

    func testTheSignInThatEndsIsSaidInTime() {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "Europe/Amsterdam")!
        func at(_ day: Int, _ hour: Int) -> Date { calendar.date(from: DateComponents(year: 2030, month: 1, day: day, hour: hour))! }
        let end = Int64(at(20, 9).timeIntervalSince1970)
        XCTAssertNil(SignInEnd.line(end, now: at(5, 23), calendar: calendar))
        XCTAssertNotNil(SignInEnd.line(end, now: at(6, 0), calendar: calendar))
        XCTAssertNil(SignInEnd.line(end, now: at(20, 10), calendar: calendar), "It has ended")
        XCTAssertNil(SignInEnd.line(nil, now: at(6, 0), calendar: calendar))
        XCTAssertNil(SignInEnd.notice(end, told: nil, now: at(18, 23), calendar: calendar))
        XCTAssertEqual(SignInEnd.notice(end, told: nil, now: at(19, 0), calendar: calendar)?.title, "Your Tailscale sign-in ends tomorrow")
        XCTAssertEqual(SignInEnd.notice(end, told: 1, now: at(20, 1), calendar: calendar)?.title, "Your Tailscale sign-in ends today")
        XCTAssertNil(SignInEnd.notice(end, told: end, now: at(20, 1), calendar: calendar), "Said once")
        XCTAssertNil(SignInEnd.notice(nil, told: nil, now: at(20, 1), calendar: calendar))
    }

    func testUnfinishedAdditionAcrossBothSetupWrites() throws {
        let old = TsAccount(id: "", login: "first@example.com")
        var next = TsAccount(id: "abcd1234")
        let saved = TsAccounts(entries: [old, next], adding: old.id)
        let list = try Setup.trustedDecoder().decode(TsAccounts.self, from: Setup.trustedEncoder().encode(saved))
        XCTAssertEqual(list.recovery(current: old, on: false, status: nil), .undo(next.id))
        XCTAssertEqual(list.recovery(current: next, on: true, status: nil), .wait)
        XCTAssertEqual(list.recovery(current: next, on: true, status: "NeedsLogin"), .undo(next.id))
        XCTAssertEqual(list.recovery(current: next, on: false, status: nil), .undo(next.id))
        XCTAssertEqual(list.recovery(current: next, on: true, status: "Running"), .finish)
        next.home.tsEnrolled = "fixture"
        XCTAssertEqual(list.recovery(current: next, on: false, status: nil), .finish)
    }

    func testUnusedOrHeldAccountKeepsSetupWithoutProvidingAnExit() {
        let list = TsAccounts()
        var setup = Setup()
        XCTAssertFalse(list.keepsSetup(held: false, home: setup.home))
        XCTAssertTrue(list.keepsSetup(held: true, home: setup.home))
        setup.home.tsEnrolled = "fixture"
        XCTAssertTrue(list.keepsSetup(held: false, home: setup.home))
        XCTAssertFalse(setup.hasExit(signedIn: false))
    }

    /// Reach your tailnet off: a saved key or this Mac's chosen name still belongs to this Mac.
    func testASavedKeyOrDeviceNameKeepsSetup() {
        let list = TsAccounts()
        var home = Home()
        XCTAssertFalse(list.keepsSetup(held: false, home: home, name: nil))
        XCTAssertTrue(list.keepsSetup(held: false, home: home, name: "desk"))
        home.tsAuthKey = "fixture"
        XCTAssertTrue(list.keepsSetup(held: false, home: home, name: nil))
    }

    /// Signed in to NetBird with its reach off and no exit: signing out elsewhere must not reset the app.
    func testAnUnusedNetbirdSignInKeepsSetup() {
        let list = TsAccounts()
        var setup = Setup()
        setup.home.nbManagementUrl = "https://nb.example.com"
        XCTAssertFalse(list.keepsSetup(held: false, home: setup.home), "a server alone is no sign-in")
        setup.home.nbPrivateKey = "fixture"
        XCTAssertTrue(list.keepsSetup(held: false, home: setup.home))
        XCTAssertFalse(setup.hasExit(signedIn: false))
    }

    /// With only a NetBird sign-in left the VPN still stops cleanly; its copy in the extension isn't owed an erase.
    func testTheLastSignOutStopsAndErasesOnlyWhatIsLeft() {
        let list = TsAccounts()
        var home = Home()
        func left(held: Bool = false) -> [Bool] { let l = list.lastSignOut(held: held, home: home); return [l.stops, l.erases] }
        XCTAssertEqual(left(), [true, true])
        home.nbManagementUrl = "https://nb.example.com"; home.nbPrivateKey = "fixture"
        XCTAssertEqual(left(), [true, false])
        XCTAssertEqual(left(held: true), [false, false])
        home.tsEnrolled = "fixture"
        XCTAssertEqual(left(), [false, false], "a Tailscale account stays as before")
    }

    func testASlowKeySignInNamesTheKey() {
        XCTAssertEqual(TsLogin.KeyWait.slow, "Sign-in hasn't finished. The key may have expired or been used already. If it is new, check your connection and the server address.")
    }

    func testAdditionWithoutASelectionKeepsTheFirstSavedAccount() {
        let old = TsAccount(id: "", login: "first@example.com")
        var list = TsAccounts(entries: [old], adding: "*")
        let change = list.prepare(TsAccount(id: "abcd1234"), in: Setup(), current: nil)
        XCTAssertEqual(list.entries.first?.login, old.login)
        XCTAssertEqual(list.recovery(current: change.next, on: false, status: nil), .undo(change.next.id))
    }

    func testNewCredentialsForgetOnlyTheirOwnLabel() {
        let old = TsAccount(id: "", login: "first@example.com", network: "first.example", expired: true)
        var list = TsAccounts(entries: [old, TsAccount(id: "abcd1234", login: "other@example.com")])
        list.clearLabel("", home: Home(tailscale: true))
        XCTAssertFalse(list.entries[0].known)
        XCTAssertTrue(list.entries[0].network.isEmpty)
        XCTAssertFalse(list.entries[0].expired)
        XCTAssertTrue(list.entries[1].known)
    }

    func testMissingFallbackRestoresExitButKeepsBlock() {
        var s = Setup()
        s.routes.append(Route(id: "exit", tsExit: "fixture"))
        s.defaultRoute = "exit"
        s.profiles = [Profile(name: "Work", defaultRoute: "exit")]
        var first = TsAccount(id: ""), other = TsAccount(id: "abcd1234")
        s.useAccount(other, settingAside: &first)
        s.routes.removeAll()
        s.defaultRoute = DIRECT
        s.profiles[0].defaultRoute = BLOCK
        s.useAccount(first, settingAside: &other)
        XCTAssertEqual(s.defaultRoute, "exit")
        XCTAssertEqual(s.profiles[0].defaultRoute, BLOCK)
    }

    func testSwitchBackOnlyRestoresUnclaimedDestinations() {
        var s = Setup()
        s.routes.append(Route(id: "exit", tsExit: "100.64.0.9"))
        s.defaultRoute = "exit"
        s.apps = ["one": "exit", "two": "exit"]
        s.sites = ["one.example": "exit", "two.example": "exit"]
        s.profiles = [Profile(name: "Work", defaultRoute: "exit", apps: s.apps, sites: s.sites)]
        s.home = Home(tailscale: true, tsSuffix: "tailnet.example", subnets: ["192.168.0.0/24"])
        s.localTailscaleName = "laptop"
        let original = s
        var first = TsAccount(id: ""), second = TsAccount(id: "abcd1234")
        s.useAccount(second, settingAside: &first)
        XCTAssertEqual(s.defaultRoute, "nl")
        XCTAssertTrue(s.apps.isEmpty && s.sites.isEmpty && s.profiles[0].apps.isEmpty && s.home.subnets.isEmpty)
        var changed = s
        s.useAccount(first, settingAside: &second)
        XCTAssertEqual(original, s)
        changed.apps["two"] = DIRECT
        changed.sites["one.example"] = DIRECT
        changed.profiles[0].defaultRoute = DIRECT
        changed.defaultRoute = DIRECT
        changed.useAccount(first, settingAside: &second)
        XCTAssertEqual(changed.apps, ["one": "exit", "two": DIRECT])
        XCTAssertEqual(changed.sites, ["one.example": DIRECT, "two.example": "exit"])
        XCTAssertEqual(changed.profiles[0].defaultRoute, DIRECT)
        XCTAssertEqual(changed.defaultRoute, DIRECT)
    }

    func testAnAccountComesBackToTheProfileItWasUsedIn() {
        var s = Setup()
        s.routes.append(Route(id: "exit", tsExit: "100.64.0.9"))
        s.profiles = [Profile(name: "Work", defaultRoute: "nl"), Profile(name: "Home", defaultRoute: "nl")]
        s.profile = "Work"
        s.defaultRoute = "exit"
        s.apps = ["one": "exit"]
        var first = TsAccount(id: ""), second = TsAccount(id: "abcd1234")
        s.useAccount(second, settingAside: &first)
        var renamed = s
        s.use("Home")
        s.useAccount(first, settingAside: &second)
        // Home was in use then: what went through the exit in Work comes back to Work alone.
        XCTAssertEqual(s.defaultRoute, "nl")
        XCTAssertTrue(s.apps.isEmpty)
        s.use("Work")
        XCTAssertEqual(s.defaultRoute, "exit")
        XCTAssertEqual(s.apps, ["one": "exit"])
        renamed.rename("Work", "Job")
        renamed.useAccount(first, settingAside: &second)
        XCTAssertEqual(renamed.apps, ["one": "exit"])
    }

    func testParkedAccountFollowsProfileRenameAndForget() throws {
        let first = TsAccount(id: "abcd1234", login: "fixture-first")
        let second = TsAccount(id: "bbbb1234", login: "fixture-second")
        for wasActive in [false, true] {
            var setup = Setup(routes: [Route(id: "exit", tsExit: "100.64.0.9")], defaultRoute: DIRECT)
            setup.profiles = [Profile(name: "Work", defaultRoute: DIRECT, apps: ["one": "exit"]),
                              Profile(name: "Home", defaultRoute: DIRECT, apps: ["two": "exit"])]
            setup.use(wasActive ? "Work" : "Home")
            setup.home.tsAccount = first.id
            var list = TsAccounts(entries: [first, second])
            let switched = list.prepare(second, in: setup, current: first).after
            for name in ["Office", nil] as [String?] {
                var edited = switched, accounts = list
                if let name { edited.rename("Work", name) }
                else { edited.forget("Work"); edited.saveAs("Work") }
                XCTAssertTrue(accounts.editProfile("Work", to: name))
                let parked = try XCTUnwrap(accounts.entries.first { $0.id == first.id })
                XCTAssertNil(parked.profiles["Work"])
                XCTAssertEqual(parked.used, wasActive ? name : "Home")
                if wasActive && name == nil { XCTAssertNil(parked.use) }
                if name == nil { edited.use("Home") }
                var restored = accounts.prepare(parked, in: edited, current: second).after
                if restored.profile == "Home" { XCTAssertEqual(restored.apps["two"], "exit") }
                restored.use(name ?? "Work")
                XCTAssertEqual(restored.apps["one"], name == nil ? nil : "exit")
            }
        }
    }

    func testASignInThatWasNeverFinishedIsNoAccount() {
        var s = Setup()
        s.home.tsAccount = "abcd1234"
        s.home.tailscale = true
        var list = TsAccounts(entries: [TsAccount(id: "", login: "ada@example.com", network: "tailnet.example"), TsAccount(id: "abcd1234")])
        _ = list.prepare(list.entries[0], in: s, current: list.entries[1])
        XCTAssertEqual(list.entries.map(\.id), [""])
    }

    func testRefusedSwitchRestoresOldSetupAndKeepsBothAccounts() {
        var s = Setup()
        s.home.tailscale = true
        s.home.tsEnrolled = "first"
        let original = s
        var list = TsAccounts()
        let change = list.prepare(TsAccount(id: "abcd1234"), in: s, current: TsAccount(id: ""))
        s = change.after
        change.rollback(&s)
        XCTAssertEqual(s, original)
        XCTAssertEqual(list.entries.map(\.id), ["", "abcd1234"])
    }

    func testSwitchStopsEveryKindOfSharingBeforeSetupChanges() throws {
        let file = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appending(path: "App/AppModel.swift")
        let source = try String(contentsOf: file, encoding: .utf8)
        let clear = try XCTUnwrap(source.range(of: "private func clearSharing()"))
        let end = try XCTUnwrap(source.range(of: "func addAccount()", range: clear.upperBound..<source.endIndex))
        for control in ["InboundControl", "FilesControl", "ExitNodeControl", "LocalNetworksControl"] {
            XCTAssertTrue(source[clear.upperBound..<end.lowerBound].contains(control + ".shared.clear()"))
        }
        let start = try XCTUnwrap(source.range(of: "func switchAccount(_ next:"))
        let update = try XCTUnwrap(source.range(of: "store.update", range: start.upperBound..<source.endIndex))
        XCTAssertTrue(source[start.upperBound..<update.lowerBound].contains("clearSharing()"))
    }

    func testDuplicateNeedsTheSameServerLoginAndNetwork() {
        let saved = TsAccount(id: "", login: "ada@example.com", network: "tailnet.example")
        let list = TsAccounts(entries: [saved])
        var new = saved
        new.id = "abcd1234"
        XCTAssertEqual(list.duplicate(of: new)?.id, "")
        new.home.tsControlUrl = "https://control.example"
        XCTAssertNil(list.duplicate(of: new))
        XCTAssertNil(list.duplicate(of: TsAccount(id: "abcd1234")))
    }

    func testBrowserSetupShowsTheWarningAndWaitingStates() {
        let feature = TailscaleBrowserSetup(enabled: true)
        XCTAssertEqual(feature.presentation(.turnOn, hasSavedKey: true, waiting: false),
                       .offer(keepKey: .turnOn))
        XCTAssertEqual(feature.presentation(.open, hasSavedKey: true, waiting: false), .offer(keepKey: nil))
        XCTAssertEqual(feature.presentation(.wait, hasSavedKey: false, waiting: true), .waiting)
        XCTAssertEqual(feature.presentation(.open, hasSavedKey: false, waiting: false), .legacy(.open))
        XCTAssertEqual(feature.presentation(nil, hasSavedKey: true, waiting: false), .legacy(nil))
        XCTAssertEqual(TailscaleBrowserSetup.buttonTitle, "Sign In with Browser")
        XCTAssertEqual(TailscaleBrowserSetup.warning, "Forgets the saved auth key.")
        XCTAssertEqual(TailscaleBrowserSetup.waitingText, "Getting the sign-in page…")
    }

    func testBrowserSetupOffPreservesEveryLegacyAction() {
        XCTAssertFalse(TailscaleBrowserSetup.production)
        let feature = TailscaleBrowserSetup(enabled: TailscaleBrowserSetup.production)
        let actions: [TsLogin.BrowserAction?] = [.turnOn, .resume, .enable, .wait, .open, .invalidLink, nil]
        for action in actions {
            XCTAssertEqual(feature.presentation(action, hasSavedKey: true, waiting: true), .legacy(action))
        }
        XCTAssertNil(feature.choice(hasSavedKey: true, phase: .off))
    }

    func testBrowserSetupOnlyMakesAnExplicitBrowserChoice() throws {
        let feature = TailscaleBrowserSetup(enabled: true)
        XCTAssertNil(feature.choice(hasSavedKey: false, phase: .off))
        XCTAssertNil(feature.choice(hasSavedKey: true, phase: .connecting))
        XCTAssertEqual(feature.choice(hasSavedKey: true, phase: .off), .browser)
        XCTAssertNil(feature.choice(hasSavedKey: true, phase: .paused))
        XCTAssertEqual(feature.choice(hasSavedKey: true, phase: .on), .browser)

        var setup = Setup()
        setup.home.tsAuthKey = "fixture-pending-key"
        TsLogin.prepareSignIn(.keepSavedKey, in: &setup)
        XCTAssertNotNil(setup.home.tsAuthKey)
        let choice = try XCTUnwrap(feature.choice(hasSavedKey: setup.home.tsAuthKey != nil, phase: .off))
        TsLogin.prepareSignIn(choice, in: &setup)
        XCTAssertNil(setup.home.tsAuthKey)
        XCTAssertTrue(setup.home.tailscale)
    }

    func testBrowserSetupRejectsUnsafeStarts() {
        let feature = TailscaleBrowserSetup(enabled: true)
        XCTAssertNil(feature.choice(hasSavedKey: true, phase: .off, held: true))
        XCTAssertNil(feature.choice(hasSavedKey: true, phase: .off, standIn: true))
        XCTAssertNil(feature.choice(hasSavedKey: true, phase: .off, wipePending: true))
        XCTAssertNil(feature.choice(hasSavedKey: true, phase: .off, signingOut: true))
    }

    func testBrowserSetupEnablesHomeAccessEvenWithAnActiveExit() {
        var setup = Setup()
        setup.routes[0].tsExit = "192.0.2.1"
        setup.home.tsAuthKey = "fixture-pending-key"
        XCTAssertTrue(setup.tailscale)
        XCTAssertFalse(setup.home.tailscale)
        TailscaleBrowserSetup.prepare(in: &setup)
        XCTAssertTrue(setup.home.tailscale)
        XCTAssertNil(setup.home.tsAuthKey)
    }

    func testBrowserSetupTimeoutRestoresOffAndLeavesTheKeyForgotten() {
        var setup = Setup()
        setup.home.tsAuthKey = "fixture-pending-key"
        let rollback = TailscaleBrowserSetup.Rollback(phase: .off, hadHomeAccess: setup.home.tailscale)
        var attempt = TailscaleBrowserSetup.Attempt(previous: nil, identity: 1, operation: 4, rollback: rollback)
        TailscaleBrowserSetup.prepare(in: &setup)
        XCTAssertFalse(attempt.shouldStopVPN(generation: 10, phase: .off, pausePending: false),
                       "cancel before the queued start leaves the VPN alone")
        XCTAssertFalse(attempt.shouldStopVPN(generation: 11, phase: .on, pausePending: false),
                       "a VPN started by another action belongs to that action")
        XCTAssertTrue(attempt.beginVPNStart(after: 10))
        XCTAssertFalse(attempt.beginVPNStart(after: 11))
        XCTAssertTrue(attempt.shouldRestoreAccess(identity: 1, enabled: setup.home.tailscale))
        rollback.restoreAccess(in: &setup)
        XCTAssertTrue(attempt.shouldStopVPN(generation: 11, phase: .on, pausePending: false))
        XCTAssertFalse(setup.home.tailscale)
        XCTAssertNil(setup.home.tsAuthKey)
    }

    func testBrowserSetupCancellationKeepsAnAlreadyRunningVPN() {
        var setup = Setup()
        let rollback = TailscaleBrowserSetup.Rollback(phase: .on, hadHomeAccess: setup.home.tailscale)
        var attempt = TailscaleBrowserSetup.Attempt(previous: nil, identity: 1, operation: 4, rollback: rollback)
        TailscaleBrowserSetup.prepare(in: &setup)
        XCTAssertTrue(attempt.shouldRestoreAccess(identity: 1, enabled: setup.home.tailscale))
        rollback.restoreAccess(in: &setup)
        XCTAssertFalse(attempt.beginVPNStart(after: 10))
        XCTAssertFalse(attempt.shouldStopVPN(generation: 11, phase: .on, pausePending: false))
        XCTAssertFalse(setup.home.tailscale)
    }

    func testBrowserSetupCancellationKeepsAlreadyEnabledAccess() {
        var setup = Setup()
        setup.home.tailscale = true
        let rollback = TailscaleBrowserSetup.Rollback(phase: .off, hadHomeAccess: setup.home.tailscale)
        let attempt = TailscaleBrowserSetup.Attempt(previous: nil, identity: 1, operation: 4, rollback: rollback)
        TailscaleBrowserSetup.prepare(in: &setup)
        XCTAssertFalse(attempt.shouldRestoreAccess(identity: 1, enabled: setup.home.tailscale))
        rollback.restoreAccess(in: &setup)
        XCTAssertTrue(rollback.stopVPN)
        XCTAssertTrue(setup.home.tailscale)
    }

    func testBrowserSetupCancellationLeavesNewIdentityAndPauseAlone() {
        var attempt = TailscaleBrowserSetup.Attempt(previous: nil, identity: 1, operation: 4,
                                                    rollback: .init(phase: .off, hadHomeAccess: false))
        XCTAssertTrue(attempt.beginVPNStart(after: 10))
        XCTAssertFalse(attempt.shouldRestoreAccess(identity: 2, enabled: true))
        XCTAssertFalse(attempt.shouldRestoreAccess(identity: 1, enabled: false))
        XCTAssertFalse(attempt.shouldStopVPN(generation: 11, phase: .paused, pausePending: false))
        XCTAssertFalse(attempt.shouldStopVPN(generation: 11, phase: .connecting, pausePending: true))
        XCTAssertTrue(attempt.shouldStopVPN(generation: 11, phase: .connecting, pausePending: false))
    }

    func testBrowserSetupTimeoutAfterReconnectDoesNotStopTheReplacementRun() throws {
        var attempt = TailscaleBrowserSetup.Attempt(previous: nil, identity: 1, operation: 4,
                                                    rollback: .init(phase: .off, hadHomeAccess: false))
        XCTAssertTrue(attempt.beginVPNStart(after: 10))
        XCTAssertFalse(attempt.shouldFinish(operation: 4, enabled: true, hasSavedKey: false,
                                            storeReady: true, status: .signInNeeded))
        var pending: TailscaleBrowserSetup.Attempt? = attempt
        let cancelled = try XCTUnwrap(TailscaleBrowserSetup.Attempt.take(from: &pending, matching: attempt.id))
        XCTAssertNil(pending)
        XCTAssertTrue(cancelled.shouldStopVPN(generation: 11, phase: .on, pausePending: false))
        XCTAssertFalse(cancelled.shouldStopVPN(generation: 12, phase: .off, pausePending: false))
        XCTAssertFalse(cancelled.shouldStopVPN(generation: 13, phase: .connecting, pausePending: false))
        XCTAssertFalse(cancelled.shouldStopVPN(generation: 13, phase: .on, pausePending: false))
    }

    func testBrowserSetupCancelConsumesOnlyTheMatchingAttemptBeforeStart() throws {
        let attempt = TailscaleBrowserSetup.Attempt(previous: nil, identity: 1, operation: 4,
                                                    rollback: .init(phase: .off, hadHomeAccess: false))
        let stale = TailscaleBrowserSetup.Attempt(previous: nil, identity: 1, operation: 4, rollback: attempt.rollback)
        var pending: TailscaleBrowserSetup.Attempt? = attempt
        XCTAssertNil(TailscaleBrowserSetup.Attempt.take(from: &pending, matching: stale.id))
        XCTAssertEqual(pending?.id, attempt.id)
        let cancelled = try XCTUnwrap(TailscaleBrowserSetup.Attempt.take(from: &pending, matching: attempt.id))
        XCTAssertTrue(cancelled.shouldRestoreAccess(identity: 1, enabled: true))
        XCTAssertFalse(cancelled.shouldStopVPN(generation: 11, phase: .on, pausePending: false))
        XCTAssertNil(pending)
        XCTAssertNil(TailscaleBrowserSetup.Attempt.take(from: &pending, matching: attempt.id))
    }

    func testBrowserSetupSignOutConsumesAttemptAndRejectsLateCompletion() throws {
        var attempt = TailscaleBrowserSetup.Attempt(previous: nil, identity: 1, operation: 4,
                                                    rollback: .init(phase: .off, hadHomeAccess: false))
        XCTAssertTrue(attempt.beginVPNStart(after: 10))
        XCTAssertNotNil(attempt.claim("https://login.example.invalid/fresh", ready: true, operation: 4))
        XCTAssertFalse(attempt.isCurrent(identity: 1, operation: 4, enabled: true, hasSavedKey: false,
                                         status: .signInNeeded, signingOut: true, claimed: true))
        var pending: TailscaleBrowserSetup.Attempt? = attempt
        let cancelled = try XCTUnwrap(TailscaleBrowserSetup.Attempt.take(from: &pending, matching: nil))
        XCTAssertNil(TailscaleBrowserSetup.Attempt.take(from: &pending, matching: attempt.id))
        XCTAssertFalse(cancelled.shouldFinish(operation: 5, enabled: true, hasSavedKey: false,
                                              storeReady: true, status: .connected))
        XCTAssertFalse(cancelled.shouldRestoreAccess(identity: 2, enabled: true))
        XCTAssertFalse(cancelled.shouldStopVPN(generation: 12, phase: .on, pausePending: false))
    }

    func testBrowserSetupPauseDuringAttemptLeavesTheVPNPaused() throws {
        var attempt = TailscaleBrowserSetup.Attempt(previous: nil, identity: 1, operation: 4,
                                                    rollback: .init(phase: .off, hadHomeAccess: false))
        XCTAssertTrue(attempt.beginVPNStart(after: 10))
        XCTAssertFalse(attempt.isCurrent(identity: 1, operation: 4, enabled: true, hasSavedKey: false,
                                         status: .signInNeeded, pausePending: true))
        var pending: TailscaleBrowserSetup.Attempt? = attempt
        let cancelled = try XCTUnwrap(TailscaleBrowserSetup.Attempt.take(from: &pending, matching: attempt.id))
        XCTAssertFalse(cancelled.shouldStopVPN(generation: 11, phase: .on, pausePending: true))
        XCTAssertFalse(cancelled.shouldStopVPN(generation: 12, phase: .paused, pausePending: false))
    }

    func testBrowserSetupClaimsOnlyOneFreshKeylessLink() {
        let old = "https://login.tailscale.com/old"
        let fresh = "https://login.tailscale.com/fresh"
        var attempt = TailscaleBrowserSetup.Attempt(previous: old, identity: 1, operation: 4,
                                                    rollback: .init(phase: .off, hadHomeAccess: false))
        XCTAssertNil(attempt.claim(old, ready: true, operation: 4))
        XCTAssertNil(attempt.claim(fresh, ready: false, operation: 4))
        XCTAssertEqual(attempt.claim(fresh, ready: true, operation: 4), fresh)
        XCTAssertFalse(attempt.isCurrent(identity: 1, operation: 4, enabled: true, hasSavedKey: false, status: .signInNeeded))
        XCTAssertNil(attempt.claim(fresh, ready: true, operation: 4))
        XCTAssertNil(attempt.claim("https://login.tailscale.com/another", ready: true, operation: 4))
    }

    func testBrowserSetupRejectsLinksAsSoonAsSignOutStarts() {
        let link = "https://login.example.invalid/fresh"
        var attempt = TailscaleBrowserSetup.Attempt(previous: nil, identity: 1, operation: 4,
                                                    rollback: .init(phase: .off, hadHomeAccess: false))
        XCTAssertFalse(attempt.isCurrent(identity: 1, operation: 4, enabled: true, hasSavedKey: false,
                                         status: .signInNeeded, signingOut: true))
        XCTAssertFalse(attempt.isCurrent(identity: 1, operation: 5, enabled: true, hasSavedKey: false,
                                         status: .signInNeeded))
        XCTAssertNil(attempt.claim(link, ready: true, operation: 5))
        XCTAssertEqual(attempt.claim(link, ready: true, operation: 4), link)
        XCTAssertTrue(attempt.canOpenClaim(operation: 4))
        XCTAssertFalse(attempt.canOpenClaim(operation: 5))
        XCTAssertFalse(attempt.isCurrent(identity: 1, operation: 4, enabled: true, hasSavedKey: false,
                                         status: .signInNeeded, signingOut: true, claimed: true))
    }

    func testBrowserSetupCancelsWhenTheAttemptIsSuperseded() {
        var attempt = TailscaleBrowserSetup.Attempt(previous: nil, identity: 1, operation: 4,
                                                    rollback: .init(phase: .off, hadHomeAccess: false))
        XCTAssertTrue(attempt.isCurrent(identity: 1, operation: 4, enabled: true, hasSavedKey: false, status: .signInNeeded))
        XCTAssertFalse(attempt.isCurrent(identity: 2, operation: 4, enabled: true, hasSavedKey: false, status: nil),
                       "a server change replaces the saved Tailscale identity")
        XCTAssertFalse(attempt.isCurrent(identity: 1, operation: 4, enabled: false, hasSavedKey: false, status: nil))
        XCTAssertFalse(attempt.isCurrent(identity: 1, operation: 4, enabled: true, hasSavedKey: true, status: nil))
        XCTAssertFalse(attempt.isCurrent(identity: 1, operation: 4, enabled: true, hasSavedKey: false, status: .connected))
        XCTAssertFalse(attempt.isCurrent(identity: 1, operation: 4, enabled: true, hasSavedKey: false, status: .awaitingApproval))
        XCTAssertNotNil(attempt.claim("https://login.example.invalid/fresh", ready: true, operation: 4))
        XCTAssertTrue(attempt.isCurrent(identity: 1, operation: 4, enabled: true, hasSavedKey: false,
                                        status: .signInNeeded, claimed: true))
        XCTAssertFalse(attempt.isCurrent(identity: 2, operation: 4, enabled: true, hasSavedKey: false,
                                         status: .signInNeeded, claimed: true))
        XCTAssertFalse(attempt.isCurrent(identity: 1, operation: 5, enabled: true, hasSavedKey: false,
                                         status: .signInNeeded, claimed: true))
    }

    func testBrowserSetupSettlementOnlyKeepsCompletedSignIn() {
        let attempt = TailscaleBrowserSetup.Attempt(previous: nil, identity: 1, operation: 4,
                                                    rollback: .init(phase: .off, hadHomeAccess: false))
        func shouldFinish(operation: Int = 4, enabled: Bool = true, hasSavedKey: Bool = false,
                          storeReady: Bool = true, status: TailscaleStatus? = .connected) -> Bool {
            attempt.shouldFinish(operation: operation, enabled: enabled, hasSavedKey: hasSavedKey,
                                 storeReady: storeReady, status: status)
        }
        XCTAssertTrue(shouldFinish())
        XCTAssertTrue(shouldFinish(status: .awaitingApproval))
        XCTAssertFalse(shouldFinish(status: .signInNeeded))
        XCTAssertFalse(shouldFinish(status: nil))
        XCTAssertFalse(shouldFinish(operation: 5))
        XCTAssertFalse(shouldFinish(enabled: false))
        XCTAssertFalse(shouldFinish(hasSavedKey: true))
        XCTAssertFalse(shouldFinish(storeReady: false))
    }

    func testGrantFromEarlierSessionIsRejected() {
        typealias S = TsLogin.BrowserSignInGrant.Session
        let now = S(id: UUID(), tsGeneration: 4, enrollmentLabel: "node")
        let grant = TsLogin.BrowserSignInGrant(session: now, link: "https://login.example.invalid/a")
        XCTAssertEqual(grant.link, "https://login.example.invalid/a", "the grant keeps its own link")
        XCTAssertTrue(grant.isCurrent(for: now))
        XCTAssertFalse(grant.isCurrent(for: S(id: UUID(), tsGeneration: 4, enrollmentLabel: "node")), "another session")
        XCTAssertFalse(grant.isCurrent(for: S(id: now.id, tsGeneration: 5, enrollmentLabel: "node")), "an older generation")
        XCTAssertFalse(grant.isCurrent(for: S(id: now.id, tsGeneration: 5, enrollmentLabel: "node", explicitResume: true)),
                       "resume never revives an earlier generation")
        XCTAssertFalse(grant.isCurrent(for: S(id: UUID(), tsGeneration: 4, enrollmentLabel: "node", explicitResume: true)),
                       "resume never revives an earlier session")
        XCTAssertFalse(grant.isCurrent(for: S(id: now.id, tsGeneration: 4, enrollmentLabel: "other")), "a stale label alone")
    }

    func testGrantNeverRequestsKeyErase() {
        let session = TsLogin.BrowserSignInGrant.Session(id: UUID(), tsGeneration: 1, enrollmentLabel: nil)
        let grant = TsLogin.BrowserSignInGrant(session: session, link: "https://login.example.invalid/a")
        XCTAssertFalse(grant.requestsKeyErase)
        XCTAssertFalse(grant.isCurrent(for: .init(id: UUID(), tsGeneration: 1, enrollmentLabel: nil)))
        XCTAssertFalse(TsLogin.BrowserSignInGrant(session: session, link: "").requestsKeyErase)
    }

    func testExplicitResumeOverridesStaleEnrollmentLabel() {
        typealias S = TsLogin.BrowserSignInGrant.Session
        let id = UUID()
        let grant = TsLogin.BrowserSignInGrant(session: S(id: id, tsGeneration: 2, enrollmentLabel: nil), link: "https://login.example.invalid/a")
        XCTAssertFalse(grant.isCurrent(for: S(id: id, tsGeneration: 2, enrollmentLabel: "node")))
        XCTAssertTrue(grant.isCurrent(for: S(id: id, tsGeneration: 2, enrollmentLabel: "node", explicitResume: true)))
        XCTAssertTrue(grant.isCurrent(for: S(id: id, tsGeneration: 2, enrollmentLabel: nil)))
    }

    func testSlowKeyNavigationRequiresTheExactOfferAndAnIdleDestination() {
        let current = TsLogin.KeyWait.Offer(id: UUID(), submission: UUID())
        let oldWindow = TsLogin.KeyWait.Offer(id: UUID(), submission: current.submission)
        let oldSubmission = TsLogin.KeyWait.Offer(id: current.id, submission: UUID())
        XCTAssertTrue(TsLogin.canShowKeySettings(current, current: current, canNavigate: true))
        XCTAssertFalse(TsLogin.canShowKeySettings(current, current: current, canNavigate: false))
        XCTAssertFalse(TsLogin.canShowKeySettings(oldWindow, current: current, canNavigate: true))
        XCTAssertFalse(TsLogin.canShowKeySettings(oldSubmission, current: current, canNavigate: true))
        XCTAssertFalse(TsLogin.canShowKeySettings(current, current: nil, canNavigate: true))
    }

    func testBrowserConfirmationCannotUseAnIdenticalLinkFromAReplacementChallenge() {
        let raw = "https://login.example.invalid/key"
        let control = "https://control.example.invalid"
        let accepted = TsLogin.check(raw, controlUrl: control)
        let old = TsLogin.BrowserOpen(challenge: UUID(), identity: 1, operation: 2, watch: 3)
        let next = TsLogin.BrowserOpen(challenge: UUID(), identity: 1, operation: 2, watch: 3)
        XCTAssertEqual(accepted.verdict, .ask)
        XCTAssertEqual(TsLogin.browserTarget(accepted, raw: raw, openedFor: old, current: old, control: control)?.absoluteString, raw)
        XCTAssertNil(TsLogin.browserTarget(accepted, raw: raw, openedFor: old, current: next, control: control))
        XCTAssertNil(TsLogin.browserTarget(accepted, raw: raw, openedFor: old, current: nil, control: control))
        XCTAssertNil(TsLogin.browserTarget(accepted, raw: raw, openedFor: old, current: old, control: "https://login.example.invalid"))
        let refused = TsLogin.check("file:///tmp/test", controlUrl: control)
        XCTAssertNil(TsLogin.browserTarget(refused, raw: "file:///tmp/test", openedFor: old, current: old, control: control))
    }

    func testAnExistingKeyEditorIsBoundToItsControllerAndIdentityOperation() {
        let old = TsLogin.KeyEditorContext(server: "https://control.example.invalid", identity: 1, operation: 2)
        XCTAssertNotEqual(old, .init(server: old.server, identity: 2, operation: old.operation))
        XCTAssertNotEqual(old, .init(server: old.server, identity: old.identity, operation: 3))
        XCTAssertNotEqual(old, .init(server: "https://new.example.invalid", identity: old.identity, operation: old.operation))
        XCTAssertNil(TsLogin.change(url: old.server, key: "synthetic-key", to: old.server, authKey: " synthetic-key "))
    }

    func testSlowKeyOfferRequiresTwentySecondsOfTheCurrentAttempt() throws {
        typealias Wait = TsLogin.KeyWait
        let t = ContinuousClock.now
        let owner = Wait.Owner(identity: 1, controller: nil)
        let session = Wait.Session(owner: owner, operation: 1, engine: "a", watch: 1)
        var wait = Wait()
        XCTAssertNil(wait.observe(.signInNeeded, in: session, at: t))
        XCTAssertNil(wait.offer(in: session, at: t + .seconds(30)))
        let selected = wait.select(owner: owner)
        wait.admit(selected, in: session)
        XCTAssertNil(wait.observe(.starting, in: session, at: t))
        XCTAssertNil(wait.offer(in: session, at: t + .seconds(60)))
        let first = t + .seconds(61)
        XCTAssertEqual(wait.observe(.signInNeeded, in: session, at: first), first + .seconds(20))
        XCTAssertNil(wait.observe(.signInNeeded, in: session, at: first + .seconds(10)))
        XCTAssertNil(wait.offer(in: session, at: first + .milliseconds(19_999)))
        let shown = try XCTUnwrap(wait.offer(in: session, at: first + .seconds(20)))
        XCTAssertEqual(wait.offer(in: session, at: first + .seconds(21)), shown)

        XCTAssertNil(wait.observe(.awaitingApproval, in: session, at: first + .seconds(22)))
        let resumed = first + .seconds(23)
        XCTAssertEqual(wait.observe(.signInNeeded, in: session, at: resumed), resumed + .seconds(20))
        wait.keepWaiting(shown, in: session, at: resumed + .seconds(20))
        let next = try XCTUnwrap(wait.offer(in: session, at: resumed + .seconds(20)))
        XCTAssertNotEqual(shown.id, next.id)
        XCTAssertEqual(shown.submission, next.submission)
    }

    func testSlowKeyOfferRestartsAfterAConfirmedHandoffAndKeepsDismissal() throws {
        typealias Wait = TsLogin.KeyWait
        let t = ContinuousClock.now
        let owner = Wait.Owner(identity: 1, controller: Data("https://test.invalid".utf8))
        let first = Wait.Session(owner: owner, operation: 1, engine: "a", watch: 1)
        let next = Wait.Session(owner: owner, operation: 1, engine: "b", watch: 2)
        var wait = Wait()
        let selected = wait.select(owner: owner)
        wait.admit(selected, in: first)
        _ = wait.observe(.signInNeeded, in: first, at: t)
        let original = try XCTUnwrap(wait.offer(in: first, at: t + .seconds(20)))
        let transfer = UUID()
        let ticket = try XCTUnwrap(wait.suspend(in: first, transaction: transfer))
        XCTAssertNil(wait.offer(in: first, at: t + .seconds(21)))
        wait.resume(ticket, transaction: UUID(), in: next)
        XCTAssertNil(wait.observe(.signInNeeded, in: next, at: t + .seconds(21)))
        wait.resume(ticket, transaction: transfer, in: next)
        XCTAssertNil(wait.observe(.connected, in: first, at: t + .seconds(25)))
        XCTAssertNil(wait.offer(in: next, at: t + .seconds(40)))
        let observation = t + .seconds(41)
        _ = wait.observe(.signInNeeded, in: next, at: observation)
        XCTAssertNil(wait.offer(in: next, at: observation + .milliseconds(19_999)))
        let shown = try XCTUnwrap(wait.offer(in: next, at: observation + .seconds(20)))
        XCTAssertNotEqual(original.id, shown.id)
        XCTAssertEqual(original.submission, shown.submission)
        wait.keepWaiting(shown, in: next, at: observation + .seconds(20))
        let waking = UUID()
        let wake = try XCTUnwrap(wait.suspend(in: next, transaction: waking))
        let afterWake = Wait.Session(owner: owner, operation: 1, engine: "b", watch: 3)
        wait.resume(wake, transaction: waking, in: afterWake)
        XCTAssertNil(wait.observe(.signInNeeded, in: afterWake, at: observation + .seconds(40)))
        XCTAssertNil(wait.offer(in: afterWake, at: observation + .seconds(120)))
    }

    func testSlowKeyOfferActionsCannotTargetAReplacement() throws {
        typealias Wait = TsLogin.KeyWait
        let t = ContinuousClock.now
        let owner = Wait.Owner(identity: 1, controller: nil)
        let first = Wait.Session(owner: owner, operation: 1, engine: "same", watch: 1)
        let changed = Wait.Owner(identity: 2, controller: nil)
        let second = Wait.Session(owner: changed, operation: 2, engine: "same", watch: 2)
        var wait = Wait()
        let selected = wait.select(owner: owner)
        wait.admit(selected, in: first)
        _ = wait.observe(.signInNeeded, in: first, at: t)
        let one = try XCTUnwrap(wait.offer(in: first, at: t + .seconds(20)))
        let transfer = UUID()
        let old = try XCTUnwrap(wait.suspend(in: first, transaction: transfer))
        wait.resume(old, transaction: transfer, in: second)
        XCTAssertNil(wait.observe(.signInNeeded, in: second, at: t + .seconds(21)))
        let fresh = t + .seconds(22)
        let nextSelection = wait.select(owner: changed)
        wait.admit(nextSelection, in: second)
        wait.resume(old, transaction: transfer, in: first)
        _ = wait.observe(.signInNeeded, in: second, at: fresh)
        let due = fresh + .seconds(20)
        let two = try XCTUnwrap(wait.offer(in: second, at: due))
        XCTAssertNotEqual(one.submission, two.submission)
        wait.keepWaiting(one, in: second, at: due)
        XCTAssertEqual(wait.offer(in: second, at: due), two)
        wait.chooseBrowser(in: first)
        XCTAssertEqual(wait.offer(in: second, at: due), two)
        wait.chooseBrowser(in: second)
        XCTAssertNil(wait.offer(in: second, at: due))
    }

    func testOlderKeySubmissionCannotAdmitOverASuccessorWithTheSameOwner() throws {
        typealias Wait = TsLogin.KeyWait
        let t = ContinuousClock.now
        let owner = Wait.Owner(identity: 1, controller: nil)
        let session = Wait.Session(owner: owner, operation: 1, engine: "a", watch: 1)
        var wait = Wait()
        let old = wait.select(owner: owner)
        let current = wait.select(owner: owner)
        wait.abandon(old)
        wait.admit(old, in: session)
        XCTAssertNil(wait.observe(.signInNeeded, in: session, at: t))
        XCTAssertTrue(wait.selected(current))
        wait.admit(current, in: session)
        XCTAssertEqual(wait.observe(.signInNeeded, in: session, at: t), t + .seconds(20))
        wait.admit(old, in: session)
        XCTAssertEqual(try XCTUnwrap(wait.offer(in: session, at: t + .seconds(20))).submission, current.id)
    }

    func testTheFirstExactSignInRoutingInstallConsumesTheURLProof() throws {
        typealias Wait = TsLogin.KeyWait
        let owner = Wait.Owner(identity: 1, controller: nil)
        let session = Wait.Session(owner: owner, operation: 8, engine: "before", watch: 3)
        let issuance = UUID(), ordinary = UUID(), fromURL = UUID()
        for (first, competing) in [(ordinary, fromURL), (fromURL, ordinary)] {
            var route = Wait.RoutingReload(session: session, issuance: issuance, previous: "off", target: "on")
            route.prepare(first, in: session, issuance: issuance, previous: "off", target: "on")
            let event = try XCTUnwrap(route.claim(first, in: session, issuance: issuance))
            route.prepare(competing, in: session, issuance: issuance, previous: "off", target: "on")
            XCTAssertNil(route.claim(competing, in: session, issuance: issuance))
            XCTAssertFalse(route.confirm(competing, event: event, owner: owner, operation: 8, issuance: issuance, revision: "on"))
            XCTAssertTrue(route.confirm(first, event: event, owner: owner, operation: 8, issuance: issuance, revision: "on"))
            XCTAssertFalse(route.confirm(first, event: event, owner: owner, operation: 8, issuance: issuance, revision: "on"))
            route.prepare(competing, in: session, issuance: issuance, previous: "off", target: "on")
            XCTAssertNil(route.claim(competing, in: session, issuance: issuance))
        }
    }

    func testAReplacedOrUnverifiedSignInRoutingInstallCannotRearm() throws {
        typealias Wait = TsLogin.KeyWait
        let owner = Wait.Owner(identity: 1, controller: nil)
        let old = Wait.Session(owner: owner, operation: 8, engine: "before", watch: 3)
        let restarted = Wait.Session(owner: owner, operation: 9, engine: "before", watch: 4)
        let issuance = UUID(), losing = UUID(), winning = UUID()
        var route = Wait.RoutingReload(session: old, issuance: issuance, previous: "off", target: "on")
        route.prepare(losing, in: old, issuance: issuance, previous: "off", target: "on")
        route.prepare(winning, in: old, issuance: issuance, previous: "off", target: "on")
        XCTAssertNil(route.claim(losing, in: old, issuance: issuance))
        XCTAssertNil(route.claim(winning, in: restarted, issuance: issuance))
        XCTAssertNil(route.claim(winning, in: old, issuance: UUID()))
        let event = try XCTUnwrap(route.claim(winning, in: old, issuance: issuance))
        XCTAssertFalse(route.confirm(winning, event: UUID(), owner: owner, operation: 8, issuance: issuance, revision: "on"))
        XCTAssertFalse(route.confirm(winning, event: event, owner: owner, operation: 9, issuance: issuance, revision: "on"))
        XCTAssertFalse(route.confirm(winning, event: event, owner: owner, operation: 8, issuance: issuance, revision: "on"))

        var mismatch = Wait.RoutingReload(session: old, issuance: issuance, previous: "off", target: "on")
        mismatch.prepare(winning, in: old, issuance: issuance, previous: "off", target: "different")
        XCTAssertNil(mismatch.claim(winning, in: old, issuance: issuance))
        mismatch.prepare(winning, in: old, issuance: issuance, previous: "off", target: "on")
        let exact = try XCTUnwrap(mismatch.claim(winning, in: old, issuance: issuance))
        XCTAssertFalse(mismatch.confirm(winning, event: exact, owner: owner, operation: 8, issuance: issuance, revision: "different"))
        XCTAssertFalse(mismatch.confirm(winning, event: exact, owner: owner, operation: 8, issuance: issuance, revision: "on"))
    }

    func testSlowOfferRequiresTheExactKeyAndEndsIfSignInFinishesAtNineteenSeconds() {
        typealias Wait = TsLogin.KeyWait
        let t = ContinuousClock.now
        var home = Home(tsControlUrl: "https://control.invalid")
        home.tsAuthKey = "synthetic-key"
        let owner = Wait.Owner(identity: 1, controller: Data("https://control.invalid".utf8),
                               keyFingerprint: Running.fingerprint("synthetic-key"))
        XCTAssertTrue(owner.matches(home))
        home.tsAuthKey = "replacement"
        XCTAssertFalse(owner.matches(home))
        home.tsAuthKey = "synthetic-key"
        home.tsControlUrl = "https://another.invalid"
        XCTAssertFalse(owner.matches(home))
        let session = Wait.Session(owner: owner, operation: 2, engine: "fresh", watch: 3)
        var wait = Wait()
        let selected = wait.select(owner: owner)
        wait.admit(selected, in: session)
        XCTAssertEqual(wait.observe(.signInNeeded, in: session, at: t), t + .seconds(20))
        XCTAssertNil(wait.observe(.connected, in: session, at: t + .seconds(19)))
        XCTAssertNil(wait.offer(in: session, at: t + .seconds(20)))
        XCTAssertNil(wait.observe(.signInNeeded, in: session, at: t + .seconds(21)))
    }

    func testSavedKeyReconnectRequiresItsOwnSuccessfulEraseAndExactCredentialIncarnation() {
        typealias Wait = TsLogin.KeyWait
        XCTAssertTrue(Wait.observesSavedReconnect(identity: 7, current: 7, erased: true))
        XCTAssertFalse(Wait.observesSavedReconnect(identity: nil, current: 7, erased: true))
        XCTAssertFalse(Wait.observesSavedReconnect(identity: 7, current: 7, erased: false))
        XCTAssertFalse(Wait.observesSavedReconnect(identity: 7, current: 8, erased: true))
    }

    func testRequestedLocalTailscaleNameValidation() {
        let longest = String(repeating: "a", count: 63)
        XCTAssertEqual(TsLogin.deviceName("  Test-Node7\n"), "Test-Node7")
        XCTAssertEqual(TsLogin.deviceName("7"), "7")
        XCTAssertEqual(TsLogin.deviceName(longest), longest)
        for invalid in ["", " ", "-start", "end-", "some name", "name\ninside", "name.example", "underscored_name", "nœud", longest + "a"] {
            XCTAssertNil(TsLogin.deviceName(invalid), invalid)
        }
    }

    func testDeviceNameEditorRejectsStaleContextAtEveryFence() throws {
        let owner = TsLogin.KeyEditorContext(server: "https://control.example.invalid", identity: 1, operation: 2)
        let replacements: [TsLogin.KeyEditorContext?] = [
            nil,
            .init(server: owner.server, identity: 1, operation: 3), // Sign-out started.
            .init(server: owner.server, identity: 2, operation: 2), // Identity erased.
            .init(server: "https://other.example.invalid", identity: 1, operation: 2)
        ]
        for replacement in replacements {
            let editor = TsLogin.DeviceNameEditor()
            let unopened = editor.offer(for: owner)
            XCTAssertFalse(editor.open(unopened, current: replacement, hostname: "unbraid"))
            XCTAssertFalse(editor.open(unopened, current: owner, hostname: "unbraid"))

            let opened = editor.offer(for: owner)
            XCTAssertTrue(editor.open(opened, current: owner, hostname: "unbraid"))
            XCTAssertNil(editor.beginSave(opened, change: .rename("node"), current: replacement, hostname: "unbraid"))
            XCTAssertNil(editor.beginSave(opened, change: .rename("node"), current: owner, hostname: "unbraid"))

            let writing = editor.offer(for: owner)
            XCTAssertTrue(editor.open(writing, current: owner, hostname: "unbraid"))
            let save = try XCTUnwrap(editor.beginSave(writing, change: .rename("node"), current: owner, hostname: "unbraid"))
            XCTAssertFalse(editor.completeSave(save, confirmed: true, current: replacement, hostname: "unbraid") { _ in XCTFail("stale write") })
            XCTAssertFalse(editor.completeSave(save, confirmed: true, current: owner, hostname: "unbraid") { _ in XCTFail("revived write") })
        }
    }

    func testDeviceNameEditorAcceptsOneOpenSaveAndWrite() throws {
        let owner = TsLogin.KeyEditorContext(server: "https://control.example.invalid", identity: 1, operation: 2)
        let same = TsLogin.KeyEditorContext(server: "HTTPS://CONTROL.example.invalid/", identity: 1, operation: 2)
        let editor = TsLogin.DeviceNameEditor()
        let token = editor.offer(for: owner)
        XCTAssertNil(editor.beginSave(token, change: .rename("node"), current: owner, hostname: "unbraid"))
        XCTAssertTrue(editor.open(token, current: same, hostname: "unbraid"))
        XCTAssertFalse(editor.open(token, current: same, hostname: "unbraid"))
        let save = try XCTUnwrap(editor.beginSave(token, change: .rename(" node "), current: owner, hostname: "unbraid"))
        XCTAssertEqual(save.hostname, "node")
        XCTAssertNil(editor.beginSave(token, change: .rename("other"), current: owner, hostname: "unbraid"))
        var writes: [String?] = []
        XCTAssertTrue(editor.completeSave(save, confirmed: true, current: same, hostname: "unbraid") { writes.append($0) })
        XCTAssertFalse(editor.completeSave(save, confirmed: true, current: owner, hostname: "unbraid") { writes.append($0) })
        XCTAssertEqual(writes, ["node"])
    }

    func testDeviceNameEditorSkipsUnchangedNamesAndResetsToDefault() throws {
        let owner = TsLogin.KeyEditorContext(server: nil, identity: 1, operation: 2)
        let editor = TsLogin.DeviceNameEditor()
        let noWrites: [(String, TsLogin.DeviceNameEditor.Change)] = [
            ("node", .rename(" node ")), ("unbraid", .reset), ("node", .rename("invalid name"))
        ]
        for (hostname, change) in noWrites {
            let token = editor.offer(for: owner)
            XCTAssertTrue(editor.open(token, current: owner, hostname: hostname))
            XCTAssertNil(editor.beginSave(token, change: change, current: owner, hostname: hostname))
            XCTAssertNil(editor.beginSave(token, change: .rename("other"), current: owner, hostname: hostname))
        }

        let token = editor.offer(for: owner)
        XCTAssertTrue(editor.open(token, current: owner, hostname: "node"))
        let save = try XCTUnwrap(editor.beginSave(token, change: .reset, current: owner, hostname: "node"))
        XCTAssertEqual(save.hostname, "unbraid")
        var writes: [String?] = []
        XCTAssertTrue(editor.completeSave(save, confirmed: true, current: owner, hostname: "node") { writes.append($0) })
        XCTAssertEqual(writes, [nil])
    }

    func testDeviceNameEditorCannotFinishAfterInvalidationOrWithoutConfirmation() throws {
        let owner = TsLogin.KeyEditorContext(server: nil, identity: 1, operation: 2)
        let editor = TsLogin.DeviceNameEditor()
        let token = editor.offer(for: owner)
        XCTAssertTrue(editor.open(token, current: owner, hostname: "unbraid"))
        let old = try XCTUnwrap(editor.beginSave(token, change: .rename("node"), current: owner, hostname: "unbraid"))
        editor.invalidate()
        XCTAssertFalse(editor.completeSave(old, confirmed: true, current: owner, hostname: "unbraid") { _ in XCTFail("invalidated write") })

        let next = editor.offer(for: owner)
        XCTAssertFalse(editor.open(token, current: owner, hostname: "unbraid"))
        XCTAssertFalse(editor.completeSave(old, confirmed: true, current: owner, hostname: "unbraid") { _ in XCTFail("invalidated write after a new offer") })
        XCTAssertTrue(editor.open(next, current: owner, hostname: "unbraid"))
        let save = try XCTUnwrap(editor.beginSave(next, change: .rename("node"), current: owner, hostname: "unbraid"))
        XCTAssertFalse(editor.completeSave(save, confirmed: false, current: owner, hostname: "unbraid") { _ in XCTFail("unconfirmed write") })
        XCTAssertFalse(editor.completeSave(save, confirmed: true, current: owner, hostname: "unbraid") { _ in XCTFail("replayed write") })
    }

    func testDeviceNameEditorRejectsOldCompletionWhileReplacementSaveIsPending() throws {
        let owner = TsLogin.KeyEditorContext(server: nil, identity: 1, operation: 2)
        let editor = TsLogin.DeviceNameEditor()
        let token = editor.offer(for: owner)
        XCTAssertTrue(editor.open(token, current: owner, hostname: "unbraid"))
        let old = try XCTUnwrap(editor.beginSave(token, change: .rename("node"), current: owner, hostname: "unbraid"))

        let next = editor.offer(for: owner)
        XCTAssertTrue(editor.open(next, current: owner, hostname: "unbraid"))
        let replacement = try XCTUnwrap(editor.beginSave(next, change: .rename("node"), current: owner, hostname: "unbraid"))
        XCTAssertFalse(editor.completeSave(old, confirmed: true, current: owner, hostname: "unbraid") { _ in XCTFail("old save wrote") })
        var writes: [String?] = []
        XCTAssertTrue(editor.completeSave(replacement, confirmed: true, current: owner, hostname: "unbraid") { writes.append($0) })
        XCTAssertEqual(writes, ["node"])
    }

    func testDeviceNameEditorAliasesShareSaveAuthority() throws {
        let owner = TsLogin.KeyEditorContext(server: nil, identity: 1, operation: 2)
        let editor = TsLogin.DeviceNameEditor()
        let token = editor.offer(for: owner)
        XCTAssertTrue(editor.open(token, current: owner, hostname: "unbraid"))
        let save = try XCTUnwrap(editor.beginSave(token, change: .rename("node"), current: owner, hostname: "unbraid"))
        let alias = editor
        var writes: [String?] = []
        XCTAssertTrue(editor.completeSave(save, confirmed: true, current: owner, hostname: "unbraid") { writes.append($0) })
        XCTAssertFalse(alias.completeSave(save, confirmed: true, current: owner, hostname: "unbraid") { writes.append($0) })
        XCTAssertEqual(writes, ["node"])

        let next = editor.offer(for: owner)
        XCTAssertTrue(editor.open(next, current: owner, hostname: "unbraid"))
        let pending = try XCTUnwrap(editor.beginSave(next, change: .rename("other"), current: owner, hostname: "unbraid"))
        alias.invalidate()
        XCTAssertFalse(editor.completeSave(pending, confirmed: true, current: owner, hostname: "unbraid") { _ in XCTFail("invalidated alias wrote") })
    }

    func testDeviceNameEditorCannotOverwriteANameChangedSinceOpen() throws {
        let owner = TsLogin.KeyEditorContext(server: nil, identity: 1, operation: 2)
        let editor = TsLogin.DeviceNameEditor()
        let token = editor.offer(for: owner)
        XCTAssertTrue(editor.open(token, current: owner, hostname: "unbraid"))
        XCTAssertNil(editor.beginSave(token, change: .rename("node"), current: owner, hostname: "other"))

        let next = editor.offer(for: owner)
        XCTAssertTrue(editor.open(next, current: owner, hostname: "unbraid"))
        let save = try XCTUnwrap(editor.beginSave(next, change: .rename("node"), current: owner, hostname: "unbraid"))
        XCTAssertFalse(editor.completeSave(save, confirmed: true, current: owner, hostname: "other") { _ in XCTFail("overwrote a newer name") })
    }

    func testPausedEnrollmentStillOffersResumeWhenSignInWasObserved() {
        let signals: [(TailscaleStatus?, Bool)] = [(.signInNeeded, false), (nil, true)]
        for (status, hasLoginURL) in signals {
            let needed = TsLogin.signInRequired(status, hasLoginURL: hasLoginURL)
            XCTAssertEqual(TsLogin.browserAction(phase: .paused, enabled: true, status: nil, link: nil,
                                                enrolled: true, signInNeededAtPause: needed), .resume)
        }
        XCTAssertFalse(TsLogin.signInRequired(.connected, hasLoginURL: false))
    }

    func testPastedAuthKeyNeverChangesTheSelectedServer() {
        for server in [nil, "https://headscale.example:8443"] {
            let change = TsLogin.change(url: server, key: "old-key", to: server, authKey: "  new-key\n")
            XCTAssertEqual(change?.url, server)
            XCTAssertEqual(change?.key, "new-key")
            XCTAssertNil(TsLogin.change(url: server, key: "old-key", to: server, authKey: " \n"))
        }
    }

    func testAuthKeySheetRefusesAServerChangedAfterOpening() {
        let openedFor = "https://headscale.example:8443"
        let message = "The server changed; open this again."
        XCTAssertEqual(TsLogin.authKeyServerError(openedFor: openedFor, current: nil), message)
        XCTAssertEqual(TsLogin.authKeyServerError(openedFor: nil, current: openedFor), message)
        XCTAssertNil(TsLogin.authKeyServerError(openedFor: openedFor, current: "HTTPS://Headscale.Example:8443/"))
    }

    func testBrowserSignInWaitsForAnExplicitOpenAfterStartOrResume() {
        let link = TsLogin.check("https://login.tailscale.com/a", controlUrl: nil)
        XCTAssertEqual(TsLogin.browserAction(phase: .off, enabled: false, status: nil, link: link), .turnOn)
        XCTAssertEqual(TsLogin.browserAction(phase: .paused, enabled: true, status: nil, link: link), .resume)
        XCTAssertEqual(TsLogin.browserAction(phase: .connecting, enabled: true, status: nil, link: link), .wait)
        XCTAssertEqual(TsLogin.browserAction(phase: .on, enabled: false, status: nil, link: link), .enable)
        XCTAssertEqual(TsLogin.browserAction(phase: .on, enabled: true, status: .signInNeeded, link: nil), .wait)
        XCTAssertEqual(TsLogin.browserAction(phase: .on, enabled: true, status: .signInNeeded, link: link), .open)
        XCTAssertNil(TsLogin.browserAction(phase: .on, enabled: true, status: .connected, link: link))
        let refused = TsLogin.check("http://headscale.example/a", controlUrl: nil)
        XCTAssertEqual(TsLogin.browserAction(phase: .on, enabled: true, status: .signInNeeded, link: refused), .invalidLink)
    }

    func testPausedEnrollmentHidesSignInButSignedOutCanResume() {
        XCTAssertNil(TsLogin.browserAction(phase: .paused, enabled: true, status: nil, link: nil, enrolled: true))
        XCTAssertEqual(TsLogin.browserAction(phase: .paused, enabled: true, status: nil, link: nil, enrolled: false), .resume)
    }

    func testApprovalNamesTheAdministratorForAnOwnServer() {
        XCTAssertEqual(TsLogin.approvalText(Home(tsControlUrl: "https://headscale.example:8443")),
                       "Waiting for your administrator to approve this Mac")
        XCTAssertEqual(TsLogin.approvalText(Home()), "Waiting for approval in the Tailscale admin console")
    }

    func testServerLabelExistsWhenTailscaleIsOff() {
        XCTAssertEqual(TsLogin.serverLabel(Home()), "Tailscale (default)")
        XCTAssertEqual(TsLogin.serverLabel(Home(tsControlUrl: "https://headscale.example:8443/path")), "headscale.example:8443")
        XCTAssertEqual(TsLogin.serverLabel(Home(tsControlUrl: "http://headscale.example")), "Invalid server address")
    }

    func testSignInMethodNeedsEvidenceFromNewEnrolment() {
        XCTAssertEqual(TsLogin.enrolmentMethod(restored: false, browserOffered: false, usedKey: true), .key)
        XCTAssertEqual(TsLogin.enrolmentMethod(restored: false, browserOffered: true, usedKey: true), .browser)
        XCTAssertEqual(TsLogin.enrolmentMethod(restored: false, browserOffered: true, usedKey: false), .browser)
        XCTAssertNil(TsLogin.enrolmentMethod(restored: false, browserOffered: false, usedKey: false))
        XCTAssertNil(TsLogin.enrolmentMethod(restored: true, browserOffered: true, usedKey: true))
    }

    func testPendingPersistsUntilRunning() {
        XCTAssertTrue(TsLogin.pending(authURL: "https://login.tailscale.com/a", backend: "NeedsLogin", was: false))
        XCTAssertTrue(TsLogin.pending(authURL: nil, backend: "Starting", was: true))
        XCTAssertFalse(TsLogin.pending(authURL: nil, backend: "Running", was: true))
        XCTAssertFalse(TsLogin.pending(authURL: nil, backend: "NeedsLogin", was: false))
    }

    func testRunningBeatsALingeringAuthUrl() {
        XCTAssertFalse(TsLogin.pending(authURL: "https://login.tailscale.com/a", backend: "Running", was: true))
    }

    private func v(_ url: String, _ control: String? = nil) -> TsLogin.Verdict { TsLogin.check(url, controlUrl: control).verdict }

    func testTailscaleLinksOpenWithTheDefaultServer() {
        XCTAssertEqual(v("https://login.tailscale.com/a/1a2b3c"), .open)
        XCTAssertEqual(v("https://LOGIN.Tailscale.com./a/1a2b3c"), .open)
        XCTAssertEqual(v("https://login.tailscale.com/a/x", "https://controlplane.tailscale.com"), .open)
        XCTAssertEqual(v("https://login.tailscale.com/a/x", "  "), .open)
    }

    func testHeadscaleLinksOpenOnlyOnItsOwnHost() {
        XCTAssertEqual(v("https://hs.example.net/register/nodekey:abc", "https://hs.example.net"), .open)
        XCTAssertEqual(v("https://hs.example.net:8443/oidc/register/x", "https://hs.example.net:8443/"), .open)
        XCTAssertEqual(v("https://login.tailscale.com/a/x", "https://hs.example.net"), .ask)
        XCTAssertEqual(v("https://idp.example.org/auth", "https://hs.example.net"), .ask)
        XCTAssertEqual(v("https://login.tailscale.com/a/x", "https://other.tailscale.com"), .ask)
    }

    func testACustomLoginOnAnotherPortAsks() {
        let server = "https://hs.example.net:8443/Team"
        XCTAssertEqual(v("https://HS.example.net.:8443/login", server), .open)
        XCTAssertEqual(v("https://hs.example.net:9443/login", server), .ask)
        XCTAssertEqual(v("https://hs.example.net/login", server), .ask)
        XCTAssertEqual(v("https://hs.example.net:443/login", server), .ask)
        XCTAssertEqual(v("https://hs.example.net:443/login", "https://hs.example.net"), .open)
        XCTAssertEqual(v("https://hs.example.net/login", "https://hs.example.net:443"), .open)
    }

    func testApprovalShowsTheExplicitDestinationPort() {
        let server = "https://hs.example.net:8443"
        let result = TsLogin.check("https://hs.example.net:9443/login", controlUrl: server)
        XCTAssertEqual(result.verdict, .ask)
        XCTAssertEqual(result.host, "hs.example.net:9443")
        XCTAssertEqual(TsLogin.check("https://[2001:db8::7]:9443/login", controlUrl: server).host, "[2001:db8::7]:9443")
    }

    func testSaveRejectsAFragmentIntroducedByAKeycap() {
        XCTAssertFalse(TsLogin.canSaveControlUrl("https://hs.example.net/path#️⃣"))
    }

    func testAnUnreadableCustomServerTrustsNothing() {
        XCTAssertEqual(v("https://login.tailscale.com/a/x", "hs example net"), .ask)
        XCTAssertEqual(v("https://login.tailscale.com/a/x", "not-a-url"), .ask)
    }

    func testLookalikeHostsAsk() {
        XCTAssertEqual(v("https://login.tailscale.com.evil.example/a/x"), .ask)
        XCTAssertEqual(v("https://eviltailscale.com/a/x"), .ask)
        XCTAssertEqual(TsLogin.check("https://evil.example/a", controlUrl: nil).host, "evil.example")
        // A percent escape in the host decodes to a delimiter elsewhere: no real host has one.
        for escape in ["%5c", "%2f", "%40", "%23", "%3f", "%2e"] {
            XCTAssertEqual(v("https://evil.example\(escape).tailscale.com/a/x"), .refuse, escape)
            XCTAssertEqual(TsLogin.check("https://evil.example\(escape).hs.example.com/a", controlUrl: "https://evil.example\(escape).hs.example.com").verdict, .refuse, escape)
            XCTAssertNil(TsLogin.controlUrl("https://evil.example\(escape).hs.example.com"), escape)
        }
        // An IPv6 zone is written with one, and such a host never ends in a name.
        XCTAssertEqual(TsLogin.controlUrl("https://[fe80::1%25en0]:8443"), "https://[fe80::1%25en0]:8443")
        XCTAssertEqual(v("https://[fe80::1%25en0]:8443/a", "https://[fe80::1%25en0]:8443"), .open)
        XCTAssertEqual(v("https://[fe80::1%25en0]/a"), .ask)
    }

    func testTheLaunchedLinkIsTheCleanedOne() {
        let r = TsLogin.check("  HTTPS://login.tailscale.com/a/x?y=1  ", controlUrl: nil)
        XCTAssertEqual(r.verdict, .open)
        XCTAssertEqual(r.url, "https://login.tailscale.com/a/x?y=1")
    }

    func testNonWebOrMalformedLinksNeverOpen() {
        for u in [
            "http://login.tailscale.com/a/x", "intent://scan/#Intent;scheme=zxing;package=com.example;end",
            "javascript:alert(1)", "market://details?id=x", "https://user:pw@login.tailscale.com/a/x",
            "https:///a/x", "not a url", "https://login.tailscale.com:65536/a", "https://login.tailscale.com:0/a",
        ] {
            let r = TsLogin.check(u, controlUrl: nil)
            XCTAssertEqual(r.verdict, .refuse, u)
            XCTAssertNil(r.url, u)
        }
        XCTAssertEqual(v("https://login.tailscale.com:443/a"), .open)
        XCTAssertEqual(v("https://login.tailscale.com:1/a"), .open)
        XCTAssertEqual(v("https://login.tailscale.com:65535/a"), .open)
        // Internationalised hosts fail closed; their punycode form works.
        XCTAssertEqual(v("https://bücher.example/auth", "https://bücher.example"), .refuse)
        XCTAssertEqual(v("https://xn--bcher-kva.example/auth", "https://xn--bcher-kva.example"), .open)
    }

    /// A Headscale address is saved and compiled one way: scheme and host lowercased, the rest kept.
    func testControlUrlIsNormalised() {
        XCTAssertEqual(TsLogin.controlUrl("  HTTPS://HS.Example.COM/Path?x=Y "), "https://hs.example.com/Path?x=Y")
        XCTAssertEqual(TsLogin.controlUrl("https://hs.example.com:8443"), "https://hs.example.com:8443")
        XCTAssertEqual(TsLogin.controlUrl("https://203.0.113.7"), "https://203.0.113.7")
        XCTAssertEqual(TsLogin.controlUrl("https://[2001:DB8::7]:443"), "https://[2001:db8::7]:443")
        let once = TsLogin.controlUrl("HTTPS://Hs.Example.com")!
        XCTAssertEqual(TsLogin.controlUrl(once), once)
        for bad in ["", "http://hs.example.com", "hs.example.com", "https://", "https://user:pw@hs.example.com", "https://hs.example.com:0", "ftp://hs.example.com"] {
            XCTAssertNil(TsLogin.controlUrl(bad), bad)
        }
    }

    func testControlServerSaveRejectsQueriesAndFragments() {
        let server = "https://hs.example.net/Team"
        for suffix in ["?tenant=acme", "#setup", "?", "#"] {
            let url = server + suffix
            XCTAssertFalse(TsLogin.canSaveControlUrl(url), url)
            XCTAssertEqual(TsLogin.controlUrl(url), url, "An already saved address still parses")
        }
        XCTAssertTrue(TsLogin.canSaveControlUrl(""), "Blank selects Tailscale's default server")
        XCTAssertTrue(TsLogin.canSaveControlUrl(server))
        XCTAssertTrue(TsLogin.canSaveControlUrl(server + "%3F%23"))
        XCTAssertFalse(TsLogin.canSaveControlUrl("http://hs.example.net"))
    }

    func testAnExactLegacyAddressCanRotateItsKeyWhileAnEditedQueryIsRejectedForSave() throws {
        let saved = "https://hs.example.net/Team?tenant=acme"
        let edited = "https://hs.example.net/Team?tenant=other"
        let unchanged = try XCTUnwrap(TsLogin.controlUrl(saved))
        let rotation = try XCTUnwrap(TsLogin.change(url: saved, key: "old", to: unchanged, authKey: "new"))
        XCTAssertEqual(rotation.url, saved)
        XCTAssertEqual(rotation.key, "new")
        XCTAssertFalse(TsLogin.canSaveControlUrl(edited))
    }

    func testStartingWithSavedKeyKeepsItForConnection() {
        var setup = Setup()
        setup.home.tsControlUrl = "https://hs.example.com"
        setup.home.tsAuthKey = "fixture-pending-key"
        var expected = setup
        expected.home.tailscale = true

        TsLogin.prepareSignIn(.keepSavedKey, in: &setup)

        XCTAssertTrue(setup == expected, "Turning on Tailscale keeps the saved key for the engine")
        TsLogin.prepareSignIn(.keepSavedKey, in: &setup)
        XCTAssertTrue(setup == expected, "Starting or resuming unbraid with tailnet access already enabled keeps the key")
    }

    func testChoosingBrowserRemovesTheSavedKeyBeforeConnection() {
        var setup = Setup()
        setup.home.tsControlUrl = "https://hs.example.com"
        setup.home.tsAuthKey = "fixture-pending-key"

        TsLogin.prepareSignIn(.browser, in: &setup)

        XCTAssertTrue(setup.home.tailscale)
        XCTAssertNil(setup.home.tsAuthKey)
        XCTAssertEqual(setup.home.tsControlUrl, "https://hs.example.com")
        XCTAssertNil(setup.home.tsMethod, "The choice alone does not record a completed sign-in")
    }

    func testChoosingBrowserPreservesCurrentTailnetIdentityAndExitRoute() {
        var setup = Setup()
        setup.home.tsControlUrl = "https://hs.example.com"
        setup.home.tsAuthKey = "fixture-retained-key"
        setup.home.tsEnrolled = "fixture-node"
        setup.home.tsMethod = .key
        setup.routes = [Route(id: "tailnet", tsExit: "100.64.0.7")]
        setup.defaultRoute = "tailnet"
        var expected = setup
        expected.home.tsAuthKey = nil

        TsLogin.prepareSignIn(.browser, in: &setup)

        XCTAssertNil(setup.home.tsAuthKey)
        XCTAssertTrue(setup == expected, "The server, enrolment and exit route stay as saved")
        TsLogin.prepareSignIn(.browser, in: &setup)
        XCTAssertTrue(setup == expected, "Repeating the choice is harmless")
    }

    func testBrowserLinkWaitsForKeylessRunningConfiguration() {
        var keyed = Home()
        keyed.tsAuthKey = "fixture-pending-key"
        let keyless = Home()

        XCTAssertFalse(TsLogin.canOpenBrowserLink(saved: keyed, running: keyless))
        XCTAssertFalse(TsLogin.canOpenBrowserLink(saved: keyless, running: keyed))
        XCTAssertTrue(TsLogin.canOpenBrowserLink(saved: keyless, running: keyless))
        keyed.tsEnrolled = "fixture-node"
        XCTAssertTrue(TsLogin.canOpenBrowserLink(saved: keyless, running: keyed), "An enrolled configuration does not use its retained key")
    }

    func testServerKeyLossWarningUsesAndroidWording() {
        var setup = Setup()
        setup.home.tsAuthKey = "fixture-pending-key"
        XCTAssertEqual(TsLogin.pendingKeyLossWarning("https://hs.example.com", setup: setup, currentSheet: true,
                                                      setupSaved: true, phase: .off, routesTailscale: nil,
                                                      runningHome: nil, latest: nil, shown: nil),
                       "Changing the server forgets the key you saved.")
    }

    func testControlServerWarningFollowsValidChangesToSavedPendingKey() {
        var setup = Setup()
        setup.home.tsControlUrl = "https://hs.example.com"
        setup.home.tsAuthKey = "fixture-pending-key"

        func warns(_ input: String) -> Bool {
            TsLogin.pendingKeyLossWarning(input, setup: setup, currentSheet: true, setupSaved: true,
                                          phase: .off, routesTailscale: nil, runningHome: nil, latest: nil, shown: nil) != nil
        }

        XCTAssertTrue(warns("  HTTPS://other.Example.com  "))
        XCTAssertTrue(warns(""), "Deliberately clearing a saved custom server selects the default")
        for equivalent in ["https://hs.example.com", "HTTPS://HS.Example.com/"] {
            XCTAssertFalse(warns(equivalent))
        }
        for invalid in ["http://other.example.com", "https://other.example.com#edit", "https://other.example.com?key=x"] {
            XCTAssertFalse(warns(invalid))
        }
        setup.routes = [Route(id: "tailnet", tsExit: "100.64.0.7")]
        XCTAssertFalse(warns("https://other.example.com"))
        setup.routes = []
        setup.home.tsControlUrl = nil
        XCTAssertFalse(warns("   "), "Blank while on the default server keeps the key")
        XCTAssertFalse(warns("https://controlplane.tailscale.com/"))
        XCTAssertTrue(warns("https://other.example.com"))
    }

    func testControlServerWarningNeedsCurrentUnenrolledScopeAndStatus() {
        var setup = Setup()
        setup.home.tsControlUrl = "https://hs.example.com"
        setup.home.tsAuthKey = "fixture-pending-key"

        func warns(phase: Snapshot.Phase = .off, routed: Bool? = nil, runningHome: Home? = nil,
                   latest: TailscaleStatus? = nil, shown: TailscaleStatus? = nil,
                   currentSheet: Bool = true, setupSaved: Bool = true) -> Bool {
            TsLogin.pendingKeyLossWarning("https://other.example.com", setup: setup, currentSheet: currentSheet,
                                          setupSaved: setupSaved, phase: phase, routesTailscale: routed,
                                          runningHome: runningHome, latest: latest, shown: shown) != nil
        }

        XCTAssertTrue(warns())
        XCTAssertFalse(warns(currentSheet: false), "Coverage for before sheet initialization and a stale or locked origin")
        XCTAssertFalse(warns(setupSaved: false))
        XCTAssertFalse(warns(phase: .paused))
        XCTAssertFalse(warns(phase: .connecting))
        XCTAssertFalse(warns(phase: .on))
        XCTAssertTrue(warns(phase: .on, routed: false))
        let pending = setup.home
        XCTAssertTrue(warns(phase: .on, routed: true, runningHome: pending, latest: .signInNeeded, shown: .signInNeeded))
        for status in [TailscaleStatus.connected, .awaitingApproval, .starting, .unknown] {
            XCTAssertFalse(warns(phase: .on, routed: true, runningHome: pending, latest: status, shown: .signInNeeded))
            XCTAssertFalse(warns(phase: .on, routed: true, runningHome: pending, latest: .signInNeeded, shown: status))
        }
        XCTAssertFalse(warns(phase: .on, routed: true, runningHome: pending, shown: .signInNeeded))
        XCTAssertFalse(warns(phase: .on, routed: true, latest: .signInNeeded, shown: .signInNeeded))
        XCTAssertFalse(warns(latest: .connected), "A live status can precede the corresponding state redraw")

        var prior = pending
        prior.tsAuthKey = "fixture-other-key"
        XCTAssertFalse(warns(phase: .on, routed: true, runningHome: prior, latest: .signInNeeded, shown: .signInNeeded))
        prior = pending
        prior.tsControlUrl = nil
        XCTAssertFalse(warns(phase: .on, routed: true, runningHome: prior, latest: .signInNeeded, shown: .signInNeeded))

        setup.home.tsEnrolled = "fixture-prior-enrollment"
        XCTAssertFalse(warns())
        setup.home = pending
        setup.home.tsMethod = .key
        XCTAssertFalse(warns(), "A missing marker does not make an already used key pending")
        setup.home = pending
        setup.home.tsAuthKey = nil
        XCTAssertFalse(warns())
    }

    /// The same server however spelled keeps its auth key; another server never inherits it; nothing changed is no change.
    func testServerChangeKeepsTheKeyOnlyForTheSameServer() {
        XCTAssertNil(TsLogin.change(url: "https://hs.example.com", key: "k", to: "https://hs.example.com", authKey: nil))
        XCTAssertNil(TsLogin.change(url: "HTTPS://HS.example.com", key: "k", to: "https://hs.example.com", authKey: nil))
        XCTAssertNil(TsLogin.change(url: nil, key: nil, to: nil, authKey: nil))
        let newKey = TsLogin.change(url: "https://hs.example.com", key: "k", to: "https://hs.example.com", authKey: "k2")
        XCTAssertEqual(newKey?.url, "https://hs.example.com"); XCTAssertEqual(newKey?.key, "k2")
        let other = TsLogin.change(url: "https://hs.example.com", key: "k", to: "https://other.example.com", authKey: nil)
        XCTAssertEqual(other?.url, "https://other.example.com"); XCTAssertNil(other?.key)
        let toDefault = TsLogin.change(url: "https://hs.example.com", key: "k", to: nil, authKey: nil)
        XCTAssertNotNil(toDefault); XCTAssertNil(toDefault?.url); XCTAssertNil(toDefault?.key)
    }

    /// Re-saving the same server with a trailing "/" is no change at all: no new node, so no logout, and the auth key
    /// stays. The Control Server sheet refuses a change by the same comparison.
    func testReSavingTheSameServerWithATrailingSlashKeepsTheKey() {
        XCTAssertTrue(TsLogin.sameServer("https://hs.example", "https://hs.example/"))
        XCTAssertTrue(TsLogin.sameServer("https://hs.example/", "https://hs.example"))
        XCTAssertTrue(TsLogin.sameServer("HTTPS://HS.Example/", "https://hs.example"))
        XCTAssertFalse(TsLogin.sameServer("https://hs.example/", "https://other.example"))
        for (saved, typed) in [("https://hs.example", "https://hs.example/"), ("https://hs.example/", "https://hs.example"),
                               ("https://hs.example/", "https://hs.example/")] {
            XCTAssertNil(TsLogin.change(url: saved, key: "k", to: typed, authKey: nil), "\(saved) then \(typed)")
        }
        // A new key for the same server is still saved, and the trailing "/" doesn't come back with it.
        let newKey = TsLogin.change(url: "https://hs.example/", key: "k", to: "https://hs.example", authKey: "k2")
        XCTAssertEqual(newKey?.url, "https://hs.example"); XCTAssertEqual(newKey?.key, "k2")
    }
}
