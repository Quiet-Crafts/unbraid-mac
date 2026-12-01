import XCTest

final class TsLoginTests: XCTestCase {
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
