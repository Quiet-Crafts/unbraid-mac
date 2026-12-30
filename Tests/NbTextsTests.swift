import XCTest

final class NbTextsTests: XCTestCase {
    /// The engine's words are the Android app's too: on a Mac they say so.
    func testTheEnginesReasonsNameThisMac() {
        XCTAssertEqual(NbTexts.status(ready: true, on: true, .init(state: "failed", error: "NetBird stopped. Connect again; if it keeps stopping, this phone may have been removed from your NetBird network")),
                       "NetBird stopped. Connect again; if it keeps stopping, this Mac may have been removed from your NetBird network")
        let refused = "the management server no longer accepts this phone"
        XCTAssertEqual(NbTexts.status(ready: true, on: true, .init(state: "failed", error: refused)), "Couldn't connect: the management server no longer accepts this Mac")
        XCTAssertEqual(NbTexts.status(ready: true, on: true, .init(state: "failed", error: refused, needsLogin: true)), "Sign-in needed")
    }

    /// What the question before a sign-out says is what the sign-out does.
    func testTheSignOutQuestionNamesWebsiteRulesToo() {
        XCTAssertEqual(NbTexts.signOutWarning, "NetBird exit routes and their website rules are removed. Their apps follow the default route. This Mac is removed from your NetBird network.")
        var s = Setup(routes: [Route(id: "nb", nbExit: "peer-1")], defaultRoute: DIRECT)
        s.apps = ["one": "nb"]
        s.sites = ["example.org": "nb", "blocked.example": BLOCK]
        s.routes.removeAll { $0.nbExit != nil }
        XCTAssertEqual(s.sites, ["blocked.example": BLOCK])
    }

    func testStatusPrecedence() {
        XCTAssertEqual(NbTexts.status(ready: false, on: true, .init(state: "failed")), "Couldn't connect: unknown error")
        XCTAssertEqual(NbTexts.status(ready: true, on: true, .init(state: "failed", error: "NetBird stopped. Connect again.")), "NetBird stopped. Connect again.")
        XCTAssertEqual(NbTexts.status(ready: true, on: true, .init(state: "failed", error: "no route")), "Couldn't connect: no route")
        XCTAssertEqual(NbTexts.status(ready: true, on: true, .init(state: "failed", error: "desc = setup key is invalid")), "The server refused this setup key")
        XCTAssertEqual(NbTexts.status(ready: true, on: true, .init(state: "failed", needsLogin: true)), "Sign-in needed")
        XCTAssertEqual(NbTexts.status(ready: false, on: false, nil), "Sign-in needed")
        XCTAssertEqual(NbTexts.status(ready: true, on: false, nil), "Connects with unbraid")
        XCTAssertEqual(NbTexts.status(ready: true, on: true, .init(state: "starting", error: "certificate not trusted")), NbSignIn.said("certificate not trusted"))
        XCTAssertEqual(NbTexts.status(ready: true, on: true, .init(state: "starting", error: "timeout")), "Can't reach its server yet, trying again")
        XCTAssertEqual(NbTexts.status(ready: true, on: true, .init(state: "running", management: true)), "Connected")
        XCTAssertEqual(NbTexts.status(ready: true, on: true, .init(state: "running")), "Connected · management server unreachable")
        XCTAssertEqual(NbTexts.status(ready: true, on: true, nil), "Starting")
    }

    func testSignedOutSavedSignedInRefusedAndFailedRows() {
        var setup = Setup()
        func page(_ status: NbStatus? = nil) -> NbTexts.Page { .init(setup: setup, on: true, status: status) }
        XCTAssertFalse(page().showReach)
        XCTAssertFalse(page().showSignOut)
        XCTAssertEqual(page().browser.title, "Sign in with your browser")
        setup.home = NbTexts.savingKey("example-key", in: setup.home, privateKey: "example-identity")
        setup.home.netbird = false
        XCTAssertFalse(page().signedIn)
        XCTAssertTrue(page().showReach)
        XCTAssertTrue(page().showLocalNames)
        XCTAssertTrue(page().showSignOut)
        XCTAssertEqual(page().account?.title, "Setup key saved")
        XCTAssertEqual(page().account?.caption, NbTexts.keyWait(setup))
        XCTAssertNil(page(.init(state: "failed")).account)
        setup.home.nbSetupKey = nil
        setup.home.nbNew = false
        XCTAssertTrue(page().signedIn)
        XCTAssertEqual(page().account?.caption, "NetBird · the key was erased after sign-in")
        setup.home.nbBrowserSignIn = 1
        XCTAssertEqual(page().account?.title, "Signed in with your browser")
        setup.home.nbRefused = true
        let off = NbTexts.Page(setup: setup, on: false, status: nil)
        XCTAssertFalse(off.signedIn)
        XCTAssertEqual(off.reachCaption, "Sign-in needed")
        XCTAssertEqual(off.browser.title, "Sign in again with your browser")
        XCTAssertFalse(off.showKey)
    }

    func testFirstAndReplacementKeyAndWait() {
        var setup = Setup()
        XCTAssertNil(NbTexts.keyWait(setup))
        XCTAssertTrue(NbTexts.keySheet(setup, on: false).detail.contains("turns on Reach"))
        setup.home = NbTexts.savingKey("first", in: setup.home, privateKey: "example-identity")
        XCTAssertTrue(setup.home.netbird)
        XCTAssertTrue(setup.home.nbNew)
        setup.home.netbird = false
        XCTAssertEqual(NbTexts.keySheet(setup, on: true).action, "Save key")
        XCTAssertTrue(NbTexts.keySheet(setup, on: true).detail.contains("stays off"))
        let before = NbTexts.EditContext(setup.home)
        setup.home = NbTexts.savingKey("replacement", in: setup.home, privateKey: "ignored")
        XCTAssertFalse(setup.home.netbird)
        XCTAssertEqual(setup.home.nbPrivateKey, "example-identity")
        XCTAssertFalse(before.matches(setup.home))
        setup.routes = [Route(id: "mesh", nbExit: "node")]
        setup.defaultRoute = "mesh"
        XCTAssertNil(NbTexts.keyWait(setup))
        setup.routes[0].via = "entry"
        XCTAssertNotNil(NbTexts.keyWait(setup))
        setup.home.nbRefused = true
        XCTAssertEqual(NbTexts.keyWait(setup), "To sign in, turn on “Reach your NetBird network”.")
    }

    func testRefusedKeyNeedsReachEvenWithAnExitInUse() {
        var setup = Setup(routes: [Route(id: "mesh", nbExit: "node")], defaultRoute: "mesh",
                          home: Home(nbManagementUrl: "https://example.org", nbPrivateKey: "fixture-device", nbRefused: true))
        XCTAssertEqual(NbTexts.keyWait(setup), "To sign in, turn on “Reach your NetBird network”.")
        XCTAssertEqual(NbTexts.keySheet(setup, on: true).action, "Save key")
        setup.home.netbird = true
        XCTAssertNil(NbTexts.keyWait(setup))
    }

    func testApprovedNetbirdDomainIsNotInUseWithReachOff() {
        let domain = "corp.example.org"
        let on = NbTexts.domain(domain, enabled: true, reach: true)
        let off = NbTexts.domain(domain, enabled: true, reach: false)
        XCTAssertEqual(off.title, on.title)
        XCTAssertEqual(off.caption, "Not used while Reach your NetBird network is off")
        XCTAssertTrue(on.caption.hasPrefix("On · "))
    }

    func testNetbirdLocalNamesEntryCountsRulesOnce() {
        var setup = Setup(home: Home(netbird: true, nbManagementUrl: "https://example.org", nbPrivateKey: "fixture-device"))
        setup.home.nbDns = [.init(names: "corp.example.org", servers: [], applies: true),
                            .init(names: "other.example.org", servers: [], applies: true)]
        func caption(_ supported: Bool) -> String {
            LocalNamesEntryText(pane: .home, rules: setup.prefs.dnsRules, setup: setup, phase: .off,
                                tailscaleStatus: nil, netbirdSupported: supported).caption
        }
        XCTAssertEqual(caption(true), "2 from NetBird")
        XCTAssertEqual(caption(false), "None yet")
        setup.home.nbDns.removeLast()
        setup.prefs.dnsRules = [.init(names: "local.example.org", server: "192.0.2.53", via: .netbird)]
        XCTAssertEqual(caption(true), "1 of yours · 1 from NetBird")
    }

    func testServerChoiceWarningsAndRemoval() {
        let own = "https://nb.example.org"
        XCTAssertEqual(NbTexts.serverName(nil), "NetBird")
        XCTAssertEqual(NbTexts.serverName("https://API.netbird.io/"), "NetBird")
        XCTAssertEqual(NbTexts.serverName(own + ":8443"), "nb.example.org")
        XCTAssertFalse(NbTexts.serverChanges("https://NB.example.org/", own))
        XCTAssertTrue(NbTexts.serverChanges(own + ":8443", own))
        XCTAssertTrue(NbTexts.serverChanges(nil, own))
        var setup = Setup()
        setup.routes = [Route(id: "mesh", nbExit: "node")]
        XCTAssertFalse(NbTexts.ServerChange(next: own, setup: setup).dropsRoutes)
        setup.home = NbTexts.savingKey("first", in: Home(nbManagementUrl: own), privateKey: "example-identity")
        setup.apps["example.app"] = "mesh"
        setup.sites["example.org"] = "mesh"
        let choice = NbTexts.ServerChange(next: nil, setup: setup)
        XCTAssertTrue(choice.forgetsKey)
        XCTAssertTrue(choice.dropsRoutes)
        let changed = choice.applying(to: setup)
        XCTAssertNil(changed.home.nbSetupKey)
        XCTAssertNil(changed.home.nbPrivateKey)
        XCTAssertEqual(NbTexts.serverName(changed.home.nbManagementUrl), "NetBird")
        XCTAssertTrue(changed.home.netbird)
        XCTAssertTrue(changed.routes.isEmpty)
        XCTAssertTrue(changed.apps.isEmpty)
        XCTAssertTrue(changed.sites.isEmpty)
        setup.defaultRoute = "mesh"
        XCTAssertNotNil(NbTexts.ServerChange(next: nil, setup: setup).refusal)
        XCTAssertEqual(NbTexts.ServerChange(next: nil, setup: setup).applying(to: setup), setup)
        setup.defaultRoute = DIRECT
        setup.profiles = [Profile(name: "Example profile", defaultRoute: "mesh")]
        XCTAssertNotNil(NbTexts.ServerChange(next: nil, setup: setup).refusal)
        XCTAssertNotNil(NbTexts.Page(setup: setup, on: false, status: nil).signOutRefusal)
    }

    func testDeviceAndSheetCopy() {
        XCTAssertEqual(NbTexts.overview(reach: true, exitOnly: false, ready: true, status: "Connected"), "Connected")
        XCTAssertEqual(NbTexts.overview(reach: false, exitOnly: true, ready: true, status: "Connected"), "Exit node only · Connected")
        XCTAssertEqual(NbTexts.overview(reach: false, exitOnly: false, ready: true, status: "Connected"), "Off")
        XCTAssertEqual(NbTexts.overview(reach: false, exitOnly: false, ready: false, status: "Sign-in needed"), "Not signed in")
        XCTAssertEqual(NbTexts.devices(nil, on: true), "Waiting for NetBird")
        XCTAssertEqual(NbTexts.devices(nil, on: false), "Connect to see them")
        let status = NbStatus(state: "running")
        XCTAssertEqual(NbTexts.devices(status.directory(), on: true), "This Mac only")
        XCTAssertEqual(NbTexts.deviceWait(ready: false, phase: .on, status), "Sign in to NetBird first")
        XCTAssertEqual(NbTexts.deviceWait(ready: true, phase: .off, nil), "Connect to load devices")
        XCTAssertEqual(NbTexts.deviceWait(ready: true, phase: .on, .init(state: "failed")), "NetBird couldn’t connect")
        XCTAssertEqual(NbTexts.deviceWait(ready: true, phase: .on, .init(state: "starting", error: "timeout")), "NetBird can’t reach its server yet, trying again")
        XCTAssertEqual(NbTexts.deviceWait(ready: true, phase: .on, nil), "Waiting for NetBird…")
        XCTAssertEqual(NbTexts.deviceWait(ready: true, phase: .on, .init(state: "starting", error: "certificate not trusted")), NbSignIn.said("certificate not trusted"))
        XCTAssertEqual(NbTexts.codeNote(browserOut: false), "If the page asks for a code, enter this one. If it shows a different code, cancel the sign-in.")
        XCTAssertTrue(NbTexts.codeNote(browserOut: true).hasSuffix("Your browser connects directly until you’re signed in."))
        XCTAssertEqual(NbTexts.codeSpeech("A2-B"), "A 2 - B")
        XCTAssertTrue(NbTexts.domain("corp.example.org", enabled: true).caption.hasPrefix("On · "))
        XCTAssertTrue(NbTexts.domain("corp.example.org", enabled: false).caption.hasPrefix("Off · turn on"))
        XCTAssertTrue(NbTexts.signedInFooter.contains("Routes"))
        XCTAssertTrue(NbTexts.signedOutFooter.contains("A setup key works with any server"))
    }

    func testDirectoryCountsConnectionsAndDetails() throws {
        let raw = #"{"state":"running","peers":[{"fqdn":"one.example.org","ip":"192.0.2.2","connected":true},{"fqdn":"two.example.org","ip":"192.0.2.3","connected":true,"relayed":true},{"fqdn":"three.example.org","ip":"192.0.2.4"}]}"#
        let directory = try XCTUnwrap(NbStatus.parse(Data(raw.utf8))?.directory())
        XCTAssertEqual(NbTexts.devices(directory, on: true), "This Mac and 3 others · 2 connected")
        XCTAssertEqual(directory.peers.map(\.status), ["Connected · direct", "Connected · relayed", "Not connected"])
        XCTAssertTrue(NbTexts.matches(directory.peers[0], query: "192.0.2.2"))
        XCTAssertTrue(NbTexts.matches(directory.peers[0], query: "ONE.EXAMPLE"))
        XCTAssertEqual(NbTexts.details(directory.peers[0]).first, .init(title: "NetBird name", caption: "one.example.org"))
    }

    func testBrowserSheetAndTrustWords() throws {
        let page = try XCTUnwrap(URL(string: "https://login.example.org/authorize"))
        XCTAssertEqual(NbTexts.BrowserStage(page: nil, opened: false, code: "", browserOut: false, error: nil), .goingToServer)
        XCTAssertEqual(NbTexts.BrowserStage(page: page, opened: true, code: "", browserOut: false, error: nil), .waiting(nil))
        XCTAssertEqual(NbTexts.BrowserStage(page: page, opened: true, code: "", browserOut: true, error: nil), .waiting(NbTexts.browserDirect))
        XCTAssertEqual(NbTexts.BrowserStage(page: page, opened: true, code: "A2-B", browserOut: false, error: nil),
                       .code("A2-B", NbTexts.codeNote(browserOut: false)))
        XCTAssertEqual(NbTexts.BrowserStage(page: nil, opened: false, code: "", browserOut: false, error: "Couldn't sign in"), .failed("Couldn't sign in"))
        XCTAssertEqual(NbTexts.checkLink("https://nb.example.org/login", server: "https://nb.example.org:443"), .open)
        XCTAssertEqual(NbTexts.checkLink("https://nb.example.org:8443/login", server: "https://nb.example.org"), .ask("nb.example.org:8443"))
        XCTAssertEqual(NbTexts.checkLink("https://login.netbird.io/login", server: nil), .open)
        XCTAssertEqual(NbTexts.checkLink(page.absoluteString, server: nil), .ask("login.example.org"))
        XCTAssertEqual(NbTexts.checkLink("http://login.example.org", server: nil), .refuse)
        XCTAssertEqual(NbTexts.checkLink("https://example.org@netbird.io", server: nil), .refuse)
        XCTAssertTrue(NbTexts.offersKey(after: NbSignIn.said("doesn't offer browser sign-in")))
        XCTAssertEqual(NbTexts.directQuestion("Example Browser"), "Let Example Browser connect directly?")
        XCTAssertEqual(NbSignIn.said(nil), "Couldn't sign in")
        XCTAssertEqual(NbSignIn.said("doesn't offer browser sign-in"), "This server doesn't offer browser sign-in. Use a setup key.")
        XCTAssertEqual(NbSignIn.said("already registered by a different user"), "This Mac belongs to another NetBird user. Sign out of NetBird first.")
        XCTAssertEqual(NbSignIn.said("expired_token"), "The sign-in page expired. Start again.")
        XCTAssertEqual(NbSignIn.said("needs HTTPS"), "This server's sign-in provider doesn't use HTTPS. Ask whoever runs the server to turn it on.")
        XCTAssertEqual(NbSignIn.said("certificate not trusted"), "This server's certificate isn't trusted. unbraid needs one from a public certificate authority.")
        XCTAssertEqual(NbSignIn.said("reach the management server"), "Couldn't reach the server. Check its address and your connection.")
        XCTAssertEqual(NbSignIn.said("desc = no route"), "Couldn't sign in: no route")
    }

    func testDeviceNamesAndApprovedSuffixStayVisible() {
        XCTAssertEqual(NbTexts.deviceName("my-mac-2"), "my-mac-2")
        XCTAssertNil(NbTexts.deviceName("my mac"))
        XCTAssertFalse(NbTexts.canSaveDeviceName("my-mac", original: "my-mac"))
        let home = Home(nbSuffixAllowed: "old.example.org")
        XCTAssertEqual(DnsRules.netbirdSuffixChoices("new.example.org", home: home), ["old.example.org", "new.example.org"])
        XCTAssertEqual(DnsRules.netbirdSuffixChoices("new.example.org", home: home, tailnet: "new.example.org"), ["old.example.org"])
        XCTAssertEqual(DnsRules.netbirdSuffixChoices("netbird.cloud", home: home), ["old.example.org"])
    }
}
