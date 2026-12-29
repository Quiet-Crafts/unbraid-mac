import XCTest

/// What a backup holds, how it is checked before anything changes, and how a restore merges it into this Mac's setup.
final class BackupTests: XCTestCase {
    func testOnlyLocalReaderAcceptsSecondAccountFormat() throws {
        var setup = Setup()
        let portable = Setup.localRulesEncoder(trusted: false)
        portable.outputFormatting = .sortedKeys
        let before = try portable.encode(setup)
        setup.home.tsAccount = "abcd1234"
        XCTAssertEqual(setup.format, 12)
        let data = try Setup.trustedEncoder().encode(setup)
        XCTAssertEqual((try JSONSerialization.jsonObject(with: data) as? [String: Any])?["version"] as? Int, 12)
        XCTAssertEqual(try Setup.trustedDecoder().decode(Setup.self, from: data), setup)
        XCTAssertThrowsError(try Setup.localRulesDecoder(trusted: false).decode(Setup.self, from: data))
        XCTAssertEqual(try portable.encode(setup), before)
    }

    func testARestoreSaysWhenTailscaleNeedsASignIn() {
        func said(_ setup: Setup, _ signIn: BackupTexts.TailscaleSignIn) -> [String] {
            let plan = Backup.Plan(setup: setup, holds: Backup.Summary(setup), replaces: Backup.Summary(setup))
            return BackupTexts.restoreNotes(plan, accounts: [:], tailscale: signIn, tunnelUp: false).filter { $0.contains("Tailscale") }
        }
        let exit = Setup(routes: [Route(id: "a", tsExit: "100.64.0.1")], defaultRoute: "a")
        XCTAssertEqual(said(exit, .none), ["This Mac isn't signed in to Tailscale. Routes through a Tailscale exit have no internet until you sign in under Settings › Tailscale."])
        XCTAssertEqual(said(exit, .ended), ["The Tailscale sign-in on this Mac has ended. Routes through a Tailscale exit have no internet until you sign in again under Settings › Tailscale."])
        XCTAssertEqual(said(exit, .done), [])
        XCTAssertEqual(said(Setup(), .none), [])
    }

    func testAccountIsLocalEvenInAFullBackup() throws {
        var s = full()
        let encoder = Setup.trustedEncoder()
        encoder.outputFormatting = .sortedKeys
        let old = try encoder.encode(s)
        XCTAssertFalse(String(decoding: old, as: UTF8.self).contains("tsAccount"))
        s.home.tsAccount = "abcd1234"
        let portable = try Setup.localRulesEncoder(trusted: false).encode(s)
        XCTAssertFalse(String(decoding: portable, as: UTF8.self).contains("abcd1234"))
        XCTAssertEqual(try Setup.trustedDecoder().decode(Setup.self, from: encoder.encode(s)).home.tsAccount, "abcd1234")
        for keys in [true, false] {
            let data = Backup.export(s, app: "fixture", created: .distantPast, keys: keys, localRules: false)
            XCTAssertFalse(String(decoding: data, as: UTF8.self).contains("abcd1234"))
            XCTAssertNil(try Backup.read(data, localRules: false).setup.home.tsAccount)
        }
        s.home.tsAccount = nil
        XCTAssertEqual(try encoder.encode(s), old)
    }

    func testRestorePreservesLocalTailscaleNameWithoutExportingIt() throws {
        var original = full()
        let currentName = "synthetic-current"
        let exportedName = "synthetic-export"
        original.localTailscaleName = exportedName
        var current = original
        current.localTailscaleName = currentName
        let created = Date(timeIntervalSince1970: 0)
        var unnamed = original
        unnamed.localTailscaleName = nil
        for keys in [false, true] {
            let backup = Backup.export(original, app: "fixture", created: created, keys: keys, localRules: false)
            XCTAssertFalse(backup.isEmpty)
            XCTAssertEqual(backup, Backup.export(unnamed, app: "fixture", created: created, keys: keys, localRules: false))
            XCTAssertNil(try Backup.read(backup, localRules: false).setup.localTailscaleName)
            XCTAssertNil(Backup.contents(original, keys: keys).localTailscaleName)
            XCTAssertFalse(text(original, keys: keys).contains(exportedName))
            let forged = try edited(original, keys: keys) { $0["localTailscaleName"] = exportedName }
            let content = try Backup.read(forged)
            for keep in [false, true] {
                XCTAssertEqual(Backup.restored(onto: current, from: content, keepPrevious: keep, now: .now).localTailscaleName, currentName)
                XCTAssertNil(Backup.restored(onto: Setup(), from: content, keepPrevious: keep, now: .now).localTailscaleName)
            }
        }
        XCTAssertEqual(ProfileGeneration.value(original, accounts: [:]), ProfileGeneration.value(unnamed, accounts: [:]))
    }

    private let key = String(repeating: "A", count: 42) + "E="
    private let peerKey = String(repeating: "B", count: 42) + "E="
    private let psk = String(repeating: "C", count: 42) + "E="
    private let ovpnKeyLine = "0bouqAJuJcQZUX2Zdse5dO9p48oobiTCParVDzkP"

    private var wg: WgPeer {
        try! WgConf.parse("[Interface]\nPrivateKey = \(key)\nAddress = 10.0.0.2/32\nDNS = 10.0.0.1\n[Peer]\nPublicKey = \(peerKey)\nPresharedKey = \(psk)\nEndpoint = 203.0.113.1:51820\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 15\n", name: "Home box")
    }
    private var homeWg: WgPeer {
        var p = try! WgConf.parse("[Interface]\nPrivateKey = \(key)\nAddress = 192.168.1.201/24\n[Peer]\nPublicKey = \(peerKey)\nEndpoint = home.example.org:51820\nAllowedIPs = 192.168.1.0/24\n", name: "Home")
        p.allowedIps = p.allowedIps.compactMap(Compiler.canonical)
        return p
    }
    private var ovpn: OvpnProfile { try! Manual.parseOvpn(Fixture.text("ovpn/selfhosted.ovpn"), name: "Office", username: "user-secret", password: "pass-secret") }
    private var ss: SsProfile {
        try! Manual.parseSs("ss://chacha20-ietf-poly1305:p%40ss%2Bw%20rd@[2001:db8::1]:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dsecret-host.example", name: "Outline é")
    }

    private func nl() -> Route { Route(id: "nl", loc: Location(countryId: 153, countryCode: "NL", country: "Netherlands")) }

    /// A setup using every part a backup carries, with secrets planted wherever this Mac keeps some.
    private func full() -> Setup {
        var s = Setup(
            routes: [nl(), Route(id: "w1", wg: wg, hue: 1, own: "s1"), Route(id: "o1", ovpn: ovpn, hue: 2, own: "s2"), Route(id: "x1", ss: ss, hue: 3, own: "s3"),
                     Route(id: "m1", loc: Location(provider: "mullvad", countryCode: "SE", country: "Sweden"), hue: 4),
                     Route(id: "t1", tsExit: "100.64.0.1", tsName: "box", hue: 5)],
            defaultRoute: "nl",
            apps: ["org.example.a": "w1", "org.example.b": DIRECT, "org.example.c": "m1", "org.example.d": BLOCK, "/usr/local/bin/tool": "x1"],
            sites: ["example.com": "x1", "news.example.org": DIRECT],
            home: Home(tailscale: true, tsAuthKey: "tskey-auth-SECRET", tsEnrolled: "enrolled-SECRET", tsControlUrl: "https://hs.example",
                       tsSuffix: "tail-secret.ts.net", tsSuffixConfirmed: true, subnets: ["192.168.77.0/24"], wg: homeWg),
            servers: [OwnServer(id: "s1", wg: wg), OwnServer(id: "s2", ovpn: ovpn), OwnServer(id: "s3", ss: ss)],
            opts: ["nord": ["protect": "off"]],
            profiles: [Profile(name: "Work", defaultRoute: "o1", apps: ["org.example.a": "x1", "org.example.e": "t1"], sites: ["example.com": BLOCK]),
                       Profile(name: "Home", defaultRoute: "nl", apps: ["org.example.c": "m1"])],
            profile: "Home")
        s.prefs.stats = true; s.prefs.lan = false; s.prefs.filter = Filter(id: "adguard", routes: true); s.prefs.killLevel = .home; s.prefs.alwaysOn = true
        s.profileSalt = UUID().uuidString
        s.testing = ["w1"]
        s.pendingSwitch = ProfileSwitch(id: UUID(), target: "Home", from: "Work", when: .now, switched: Profile(name: "Home", defaultRoute: "nl"))
        return s
    }

    /// A name the app takes never stops a backup: emoji made of several characters are kept, and invisible characters an
    /// older build saved are left out of the file.
    func testNamesTheAppTakesNeverStopABackup() throws {
        let family = "👨\u{200D}👩\u{200D}👧", scotland = "🏴\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}"
        for name in ["Home \(family)", "Work 👩\u{200D}💻", scotland, "می\u{200C}خواهم", String(repeating: family, count: 16)] {
            XCTAssertEqual(Manual.cleanName(name), name)
            for keys in [true, false] {
                var s = full()
                s.servers[0].wg?.name = name; s.servers[1].ovpn?.name = name; s.servers[2].ss?.name = name
                s.routes[1].wg?.name = name; s.routes[2].ovpn?.name = name; s.routes[3].ss?.name = name
                s.routes[5].tsName = name
                let back = try read(s, keys: keys).setup
                XCTAssertEqual(back.servers.map(\.name), [name, name, name])
                XCTAssertEqual(back.routes[5].tsName, name)
            }
        }
        var old = full()
        old.servers[0].wg?.name = "Ho\u{AD}me\u{200B}"; old.routes[1].wg?.name = "Ho\u{AD}me\u{200B}"
        XCTAssertEqual(try read(old).setup.servers[0].name, "Home")
        old.servers[0].wg?.name = "Home \u{AD}"; old.routes[1].wg?.name = "Home \u{AD}"; old.routes[5].tsName = " "
        XCTAssertEqual(try read(old).setup.servers[0].name, "Home")
        XCTAssertEqual(Manual.cleanName("\u{200D}"), "")
        // As long as a name can be, it still fits.
        XCTAssertEqual(Manual.cleanName(String(repeating: family, count: 40)), String(repeating: family, count: 16))
        // New names never hold them, and a file made by hand that does is still refused.
        XCTAssertEqual(Manual.cleanName("Ho\u{AD}me\u{202E}"), "Home")
        for bad in ["a\u{202E}b", "\u{200D}", "a\u{E0067}"] {
            var s = full()
            s.servers[0].wg?.name = bad
            XCTAssertFalse(refused(s).isEmpty)
        }
    }

    private func read(_ s: Setup, keys: Bool = true) throws -> Backup.Content { try Backup.read(Backup.export(s, app: "1.2.0", created: Date(timeIntervalSince1970: 1_700_000_000), keys: keys)) }
    private func text(_ s: Setup, keys: Bool = true) -> String { String(decoding: Backup.export(s, app: "1.2.0", created: .now, keys: keys), as: UTF8.self) }
    private func failure(_ f: () throws -> Any) -> Backup.Failure? {
        do { _ = try f(); XCTFail("accepted"); return nil } catch { return error as? Backup.Failure }
    }
    private func refused(_ s: Setup, file: StaticString = #filePath, line: UInt = #line) -> String {
        do { _ = try Backup.valid(s); XCTFail("accepted", file: file, line: line); return "" } catch {
            guard case .invalid(let why) = error as? Backup.Failure else { XCTFail("\(error)", file: file, line: line); return "" }
            return why
        }
    }
    private func plain(_ json: String) -> Data { Data(json.utf8) }
    private func edited(_ s: Setup, keys: Bool = true, _ change: (inout [String: Any]) -> Void) throws -> Data {
        var top = try XCTUnwrap(JSONSerialization.jsonObject(with: Backup.export(s, app: "1.2.0", created: .now, keys: keys)) as? [String: Any])
        var mac = try XCTUnwrap(top["mac"] as? [String: Any])
        change(&mac)
        top["mac"] = mac
        return try JSONSerialization.data(withJSONObject: top)
    }

    // MARK: Round trip

    func testNewKeyMenuSelectionSurvivesBackupRestore() throws {
        let date = Date(timeIntervalSince1970: 1_700_000_000)
        var original = Setup()
        original.opts = ["ivpn": ["port": "auto"]]
        let baseline = Backup.export(original, app: "1.2.0", created: date, keys: false)
        NewKeyMenu.save(.oneWeek, for: "ivpn", in: &original)
        NewKeyMenu.save(.never, for: "airvpn", in: &original)
        XCTAssertEqual(Backup.export(original, app: "1.2.0", created: date, keys: false), baseline)
        XCTAssertEqual(original.renewalInterval(for: "ivpn"), .oneWeek)
        XCTAssertEqual(original.renewalInterval(for: "airvpn"), .never)
        let old = try Backup.read(baseline)
        XCTAssertEqual(old.setup.opts, original.opts)
        XCTAssertEqual(Backup.export(old.setup, app: "1.2.0", created: date, keys: false), baseline)

        NewKeyMenu.save(.never, for: "ivpn", in: &original)
        NewKeyMenu.save(.twoWeeks, for: "airvpn", in: &original)
        for keys in [false, true] {
            let plain = Backup.export(original, app: "1.2.0", created: date, keys: keys)
            let file = try BackupFile.seal(plain, passphrase: "fixture phrase", logN: 10, r: 8, p: 1)
            let content = try Backup.read(BackupFile.open(file, passphrase: "fixture phrase"))
            let restored = Backup.restored(onto: Setup(), from: content, keepPrevious: false, now: date)
            XCTAssertEqual(restored.opts, original.opts)
            XCTAssertEqual(restored.renewalInterval(for: "ivpn"), .never)
            XCTAssertEqual(restored.renewalInterval(for: "airvpn"), .twoWeeks)
        }
        let reset = Backup.restored(onto: original, from: old, keepPrevious: false, now: date)
        XCTAssertEqual(reset.renewalInterval(for: "ivpn"), .oneWeek)
        XCTAssertEqual(reset.renewalInterval(for: "airvpn"), .never)
    }

    func testRoundTripThroughASealedFile() throws {
        let s = full()
        let file = try BackupFile.seal(Backup.export(s, app: "1.2.0", created: Date(timeIntervalSince1970: 1_700_000_000.123), keys: true),
                                       passphrase: "correct horse", logN: 10, r: 8, p: 1)
        let back = try Backup.read(BackupFile.open(file, passphrase: "correct horse"))
        XCTAssertEqual(back.app, "1.2.0")
        XCTAssertEqual(back.created.timeIntervalSince1970, 1_700_000_000.123, accuracy: 0.001)
        XCTAssertTrue(back.keys)
        XCTAssertEqual(back.setup, Backup.contents(s, keys: true))
        XCTAssertEqual(back.setup.profile, "Home")
        XCTAssertEqual(back.summary, Backup.Summary(routes: 6, apps: 7, websites: 2, profiles: 2, servers: 3, keyless: 0, homeTunnel: true))
        let top = try XCTUnwrap(JSONSerialization.jsonObject(with: Backup.export(s, app: "1.2.0", created: Date(timeIntervalSince1970: 2), keys: false)) as? [String: Any])
        XCTAssertEqual(Set(top.keys), ["format", "platform", "app", "created", "keys", "mac"])
        XCTAssertEqual(top["format"] as? Int, 1); XCTAssertEqual(top["platform"] as? String, "mac"); XCTAssertEqual(top["created"] as? Int, 2000)
        XCTAssertEqual(top["keys"] as? Bool, false)
        XCTAssertEqual((top["mac"] as? [String: Any])?["version"] as? Int, 2)
    }

    func testNoSignInTailscaleOrConsentGetsIn() throws {
        let s = full()
        let withKeys = text(s)
        for secret in ["tskey-auth-SECRET", "enrolled-SECRET", "hs.example", "tail-secret", "192.168.77.0/24", "192.168.77.0\\/24", s.profileSalt!,
                       "\"tailscale\":true", "\"stats\":true", "pendingSwitch", "profileSalt", "testing"] {
            XCTAssertFalse(withKeys.contains(secret), secret)
        }
        // Own servers are what the file is for, so with keys theirs are in it (sealed).
        for own in [key, psk, "user-secret", "pass-secret", "p@ss+w rd", "secret-host.example", ovpnKeyLine] { XCTAssertTrue(withKeys.contains(own), own) }
        // Sign-ins don't live in the setup at all: no field of it may look like one.
        let fields = Set(withKeys.matches(of: /"([A-Za-z]+)":/).map { String($0.1).lowercased() })
        XCTAssertTrue(fields.allSatisfy { k in !["token", "account", "authkey", "session", "cookie", "enrolled", "salt"].contains { k.contains($0) } }, "\(fields)")
        // Without keys: none of them at all, and nothing of Tailscale either.
        let without = text(s, keys: false)
        for secret in [key, psk, "user-secret", "pass-secret", "p@ss+w rd", "secret-host.example", ovpnKeyLine, "BEGIN PRIVATE KEY", "BEGIN CERTIFICATE",
                       "tskey-auth-SECRET", "enrolled-SECRET", "hs.example", "tail-secret", "home.example.org"] {
            XCTAssertFalse(without.contains(secret), secret)
        }
        // A Tailscale exit holds no key: it stays as it is.
        XCTAssertEqual(try read(s, keys: false).setup.route("t1"), s.route("t1"))
    }

    // MARK: Keys left out

    func testWithoutKeysEveryOwnServerWaitsForItsConfig() async throws {
        var loose = full()
        var spare = wg; spare.name = "Loose"; spare.endpoint = "203.0.113.7:51820"
        loose.routes.append(Route(id: "w2", wg: spare))
        loose.apps["org.example.f"] = "w2"
        let c = try read(loose, keys: false)
        XCTAssertFalse(c.keys)
        XCTAssertTrue(c.setup.servers.allSatisfy(\.keyless))
        XCTAssertEqual(c.setup.routes.filter(\.keyless).map(\.id), ["w1", "o1", "x1", "w2"])
        XCTAssertNil(c.setup.home.wg)
        // A route that had no own server gets one, to be given its config back through.
        let own = try XCTUnwrap(c.setup.servers.first { $0.id == c.setup.route("w2")?.own })
        XCTAssertTrue(own.keyless); XCTAssertEqual(own.name, "Loose")
        XCTAssertEqual(c.summary.keyless, 4); XCTAssertEqual(c.summary.servers, 4); XCTAssertFalse(c.summary.homeTunnel)
        // Their routes are blocked, never retried, never run on another route or Direct.
        var used = c.setup
        used.apps.merge(["org.example.g": "o1", "org.example.h": "x1"]) { $1 }
        let p = try await LinkPicker.pick(used, keep: [:], applied: nil, appliedAccounts: [:], accounts: [:], last: [:], offline: true, providers: Providers.get)
        for id in ["w1", "o1", "x1", "w2"] { XCTAssertEqual(p.blocked[id], .keyLeftOut, id); XCTAssertNil(p.links[id]) }
        XCTAssertEqual(LinkPicker.Blocked.keyLeftOut.text, "needs its config again")
        // A route through a server still waiting for its config is blocked even if the route itself isn't marked.
        var unmarked = used
        unmarked.routes = unmarked.routes.map { var r = $0; if r.id == "w1" { r.keyless = false; r.wg = wg }; return r }
        let q = try await LinkPicker.pick(unmarked, keep: [:], applied: nil, appliedAccounts: [:], accounts: [:], last: [:], offline: true, providers: Providers.get)
        XCTAssertEqual(q.blocked["w1"], .keyLeftOut)
        // Never retried, and as settled as a sign-out for taking over a running tunnel.
        var retry = RouteRetry<Int>()
        retry.update(p.blocked, setup: used, removedPins: .init(), revision: 1, attempted: [], now: .now)
        XCTAssertTrue(retry.dates.keys.allSatisfy { !["w1", "o1", "x1", "w2"].contains($0) }, "\(retry.dates)")
        XCTAssertTrue(Lifecycle.acceptsTakeover(["w1": .keyLeftOut, "nl": .signedOut("NordVPN")], activeRoutes: 3))
        XCTAssertFalse(Lifecycle.acceptsTakeover(["w1": .keyLeftOut, "nl": .waiting], activeRoutes: 3))
        // Refused in the compiled config: an app on it reaches nothing.
        let config = try Compiler.compile(Compiler.Input(setup: used, links: p.links, blocked: Set(p.blocked.keys), apps: ["org.example.g": [Compiler.pattern(forPath: "/Applications/G.app", ignoringCase: true)]],
                                                         selfPattern: Compiler.pattern(forPath: "/Applications/unbraid.app", ignoringCase: true)))
        XCTAssertNoThrow(try ConfigVet.check(config))
        XCTAssertFalse(config.contains("pass-secret"))
        XCTAssertTrue(Backup.hasSecrets(full())); XCTAssertFalse(Backup.hasSecrets(Setup()))
        XCTAssertFalse(Backup.hasSecrets(Setup(routes: [nl(), Route(id: "t", tsExit: "100.64.0.9")])))
        var homeOnly = Setup(); homeOnly.home.wg = homeWg
        XCTAssertTrue(Backup.hasSecrets(homeOnly))
    }

    func testAServerWithoutKeysTakesItsConfigAgain() async throws {
        let b = try read(full(), keys: false)
        let plan = Backup.plan(onto: Setup(), from: b, keepPrevious: true, now: .now)
        XCTAssertNil(plan.keptAs); XCTAssertFalse(plan.unkept)
        XCTAssertEqual(plan.needConfig, ["Home box", "Office", "Outline é"])
        let r = plan.setup
        XCTAssertNoThrow(try Backup.valid(r))
        var renamed = wg; renamed.name = "Renamed"
        let back = try XCTUnwrap(r.refilled("s1", with: OwnServer(id: "", wg: renamed)))
        XCTAssertNoThrow(try Backup.valid(back))
        XCTAssertEqual(back.servers.first { $0.id == "s1" }, OwnServer(id: "s1", wg: renamed))
        XCTAssertEqual(back.route("w1")?.wg, renamed); XCTAssertFalse(back.route("w1")!.keyless)
        XCTAssertTrue(back.route("o1")!.keyless)
        // Only a server waiting for its config, and only with one of its own kind.
        XCTAssertNil(back.refilled("s1", with: OwnServer(id: "", wg: wg)))
        XCTAssertNil(back.refilled("gone", with: OwnServer(id: "", wg: wg)))
        XCTAssertNil(back.refilled("s2", with: OwnServer(id: "", wg: wg)))
        let ov = try XCTUnwrap(back.refilled("s2", with: OwnServer(id: "x", ovpn: ovpn)))
        XCTAssertEqual(ov.route("o1")?.ovpn, ovpn)
        // Unblocked: it runs its own tunnel again.
        var used = back
        used.apps["org.example.z"] = "w1"
        let p = try await LinkPicker.pick(used, keep: [:], applied: nil, appliedAccounts: [:], accounts: [:], last: [:], offline: true, providers: Providers.get)
        XCTAssertNil(p.blocked["w1"]); XCTAssertNotNil(p.links["w1"]); XCTAssertEqual(p.blocked["x1"], .keyLeftOut)
    }

    /// A restore that can't be applied is recovered from as any failed change (`Lifecycle.recovery`). One that takes an
    /// app, the default or a website off Direct, or adds a Block, restricts someone: the deny-all comes first, so the
    /// rules from before the restore never let that app out. One that restricts nobody (routes moved between VPNs, a
    /// server's keys replaced or left out, a Block dropped) puts the rules from before the restore back first: every app
    /// they don't send Direct stays off Direct, and every app the backup blocks was blocked already.
    func testAFailedRestoreBringsBackTheOldRulesOnlyWhenTheyLetNobodyOut() throws {
        let backup = full()
        // Each lets one thing out that the backup restricts: the default, an app on a VPN, a blocked app, a website.
        var openDefault = backup, openApp = backup, unblocked = backup, openSite = backup
        openDefault.defaultRoute = DIRECT
        openApp.apps["org.example.c"] = DIRECT
        unblocked.apps["org.example.d"] = nil
        openSite.sites["example.com"] = DIRECT
        var vpn = backup
        vpn.apps["org.example.a"] = "m1"
        vpn.apps["org.example.z"] = BLOCK
        // Another peer: restored without keys, that server's route waits for its config (`keyLeftOut`).
        vpn.servers[0].wg?.endpoint = "203.0.113.9:51820"
        vpn.routes[1].wg = vpn.servers[0].wg
        for keys in [true, false] {
            let b = try read(backup, keys: keys)
            for keepPrevious in [false, true] {
                for (i, open) in [openDefault, openApp, unblocked, openSite].enumerated() {
                    let restricting = Backup.plan(onto: open, from: b, keepPrevious: keepPrevious, now: .now, judge: false).setup
                    XCTAssertTrue(LinkPicker.restricts(from: open, to: restricting), "case \(i) keys \(keys) keep \(keepPrevious)")
                }
                let restored = Backup.plan(onto: vpn, from: b, keepPrevious: keepPrevious, now: .now, judge: false).setup
                XCTAssertFalse(LinkPicker.restricts(from: vpn, to: restored), "keys \(keys) keep \(keepPrevious)")
                XCTAssertEqual(restored.route("w1")?.keyless, !keys)
                for app in Set(vpn.apps.keys).union(restored.apps.keys) {
                    if restored.routeOf(app) != DIRECT { XCTAssertNotEqual(vpn.routeOf(app), DIRECT, app) }
                    if restored.routeOf(app) == BLOCK { XCTAssertEqual(vpn.routeOf(app), BLOCK, app) }
                }
            }
        }
        XCTAssertEqual(Lifecycle.recovery(blocking: false, restricts: true, testChange: false).first, .denyAll)
        XCTAssertEqual(Lifecycle.recovery(blocking: false, restricts: false, testChange: false), [.previous, .denyAll])
    }

    func testRestoringWithoutKeysOnTheSameMacKeepsItsKeys() throws {
        let here = full()
        let b = try read(here, keys: false)
        let r = Backup.restored(onto: here, from: b, keepPrevious: false, now: .now)
        XCTAssertTrue(r.servers.allSatisfy { !$0.keyless } && r.routes.allSatisfy { !$0.keyless })
        XCTAssertEqual(r.servers, here.servers)
        XCTAssertEqual(r.route("w1"), here.route("w1")); XCTAssertEqual(r.route("x1"), here.route("x1")); XCTAssertEqual(r.route("o1"), here.route("o1"))
        XCTAssertEqual(r.home.wg, here.home.wg)
        XCTAssertNoThrow(try Backup.valid(r))
        // A server that changed since is not taken for the same one.
        var moved = here
        moved.servers[0].wg?.endpoint = "203.0.113.9:51820"
        XCTAssertEqual(Backup.restored(onto: moved, from: b, keepPrevious: false, now: .now).servers.filter(\.keyless).map(\.id), ["s1"])
        // Nor one renamed, or of another kind under the same id.
        var renamed = here
        renamed.servers[2].ss?.name = "Other"
        XCTAssertEqual(Backup.restored(onto: renamed, from: b, keepPrevious: false, now: .now).servers.filter(\.keyless).map(\.id), ["s3"])
        // Nor one with other allowed addresses (a narrow tunnel for a full one), or another Shadowsocks plugin.
        var wider = here
        wider.servers[0].wg?.allowedIps = ["10.0.0.0/8"]
        wider.servers[2].ss?.plugin = "v2ray-plugin"
        XCTAssertEqual(Backup.restored(onto: wider, from: b, keepPrevious: false, now: .now).servers.filter(\.keyless).map(\.id), ["s1", "s3"])
        // Keys and plugin options differing are what a keyless file never holds: still the same server.
        var rekeyed = here
        rekeyed.servers[0].wg?.privateKey = "other-key"
        rekeyed.servers[2].ss?.pluginOpts = "other"
        XCTAssertTrue(Backup.restored(onto: rekeyed, from: b, keepPrevious: false, now: .now).servers.allSatisfy { !$0.keyless })
    }

    func testAFileSavedWithoutKeysMustHoldNone() throws {
        let s = try read(full(), keys: false).setup
        XCTAssertFalse(refused(s.with { $0.servers[0].wg?.privateKey = key }).contains(key))
        _ = refused(s.with { $0.servers[1].ovpn = ovpn; $0.servers[1].keyless = true })
        _ = refused(s.with { $0.servers[2].ss?.password = "pw" })
        _ = refused(s.with { $0.routes[1].wg?.presharedKey = psk })
        // A keyless route must point at a keyless server, and a keyless server's routes must be keyless.
        _ = refused(s.with { $0.routes[1].keyless = false })
        _ = refused(s.with { $0.routes[0].keyless = true })
        _ = refused(s.with { $0.routes[1].own = nil })
        // The file itself: a keyless route given a key is refused when read, not only by `valid`.
        XCTAssertEqual(failure { try Backup.read(self.edited(self.full(), keys: false) { mac in
            var routes = mac["routes"] as! [[String: Any]]
            var w = routes[1]["wg"] as! [String: Any]; w["privateKey"] = self.key; routes[1]["wg"] = w
            mac["routes"] = routes
        }) }.map { if case .invalid = $0 { return true }; return false }, true)
    }

    // MARK: Validation

    func testValidationReusesTheImportChecks() throws {
        let f = full()
        let ok = try read(f).setup
        XCTAssertEqual(ok, Backup.contents(f, keys: true))
        let short = refused(f.with { $0.servers[0].wg?.privateKey = "short" })
        XCTAssertTrue(short.contains("own server Home box"), short); XCTAssertFalse(short.contains("short"))
        _ = refused(f.with { $0.routes[3].ss?.method = "none" })
        _ = refused(f.with { $0.routes[2].ovpn?.config = "dev tun\n" })
        XCTAssertFalse(refused(f.with { $0.servers[1].ovpn?.config += "\nbogus-directive \(self.ovpnKeyLine)" }).contains(ovpnKeyLine))
        _ = refused(f.with { $0.servers[2].ss?.pluginOpts = "cert=/etc/passwd" })
        _ = refused(f.with { $0.servers[0].wg?.endpoint = "nowhere" })
        // An MTU out of range is no damage: it is read as the import reads it.
        XCTAssertEqual(try Backup.valid(f.with { $0.servers[0].wg?.mtu = 9000 }).servers[0].wg?.mtu, 1500)
        _ = refused(f.with { $0.servers[0].wg = nil })
        _ = refused(f.with { $0.servers.append(OwnServer(id: "s1", wg: self.wg)) })
        _ = refused(f.with { $0.home.wg?.endpoint = "nowhere" })
        _ = refused(f.with { $0.defaultRoute = "gone" })
        _ = refused(f.with { $0.defaultRoute = BLOCK })
        _ = refused(f.with { $0.apps["org.example.z"] = "gone" })
        _ = refused(f.with { $0.apps["bad\u{0}key"] = DIRECT })
        _ = refused(f.with { $0.routes.append(Route(id: "nl")) })
        _ = refused(f.with { $0.routes.append(Route(id: DIRECT)) })
        _ = refused(f.with { $0.routes.append(Route(id: "bad id")) })
        _ = refused(f.with { $0.routes.append(Route(id: "zz", loc: Location(provider: "nobody"))) })
        _ = refused(f.with { $0.routes.append(Route(id: "zz", wg: self.wg, ss: self.ss)) })
        _ = refused(f.with { $0.routes.append(Route(id: "zz", tsExit: "100.64.0.1\n")) })
        _ = refused(f.with { $0.sites["Example.COM"] = DIRECT })
        _ = refused(f.with { $0.sites["example.net"] = "gone" })
        let many = f.with { s in s.sites = Dictionary(uniqueKeysWithValues: (0...Sites.max).map { ("site\($0).example.com", DIRECT) }) }
        XCTAssertEqual(many.sites.count, 5_001)
        _ = refused(many)
        _ = refused(f.with { s in s.profiles[0].sites = Dictionary(uniqueKeysWithValues: (0...Sites.max).map { ("site\($0).example.com", DIRECT) }) })
        _ = refused(f.with { $0.profiles.append(Profile(name: "work", defaultRoute: "nl")) })
        _ = refused(f.with { $0.profiles.append(Profile(name: "Far too long a name", defaultRoute: "nl")) })
        _ = refused(f.with { $0.profiles.append(Profile(name: " Padded", defaultRoute: "nl")) })
        _ = refused(f.with { s in s.profiles = (1...Setup.maxProfiles + 1).map { Profile(name: "P\($0)", defaultRoute: "nl") }; s.profile = nil })
        _ = refused(f.with { $0.profile = "Gone" })
        _ = refused(f.with { $0.profiles.append(Profile(name: "Bad", defaultRoute: "gone")) })
        _ = refused(f.with { $0.profiles.append(Profile(name: "Bad", defaultRoute: "nl", apps: ["org.example.a": "gone"])) })
        _ = refused(f.with { $0.prefs.filter = Filter(id: "no-such-filter") })
        _ = refused(f.with { $0.opts["nord"] = ["protect": String(repeating: "x", count: 300)] })
        // Over what a backup may hold is its own case, so the save sheet can say what to remove: the same setup, refused.
        XCTAssertEqual(failure { try Backup.valid(f.with { s in s.routes += (1...Backup.maxRoutes).map { Route(id: "r\($0)") } }) }, .tooBig)
        // A route still naming an own server that is gone keeps its config, no longer tied to it.
        XCTAssertNil(try Backup.valid(f.with { $0.servers.removeAll { $0.id == "s1" } }).route("w1")?.own)
    }

    func testEverySavedProfileMustBeAbleToRun() throws {
        let f = full()
        let two = f.with { s in
            s.routes += [Route(id: "t2", tsExit: "100.64.0.2")]
            s.profiles.append(Profile(name: "Odd", defaultRoute: "t1", apps: ["org.example.a": "t2"]))
        }
        // Two Tailscale exit routes run now: the profile's default node is used and the other route's apps are blocked.
        XCTAssertNoThrow(try Backup.valid(two))
        XCTAssertNoThrow(try Backup.valid(f.with { $0.profiles.append(Profile(name: "Fine", defaultRoute: "t1", apps: ["org.example.a": "t1"])) }))
        // The live setup too.
        XCTAssertNoThrow(try Backup.valid(two.with { $0.apps["org.example.a"] = "t1"; $0.apps["org.example.b"] = "t2" }))
    }

    func testTheInnerSetupIsReadStrictly() throws {
        let f = full()
        // A value that is there but can't be read fails the backup: read leniently, the route would be left out and
        // its apps blocked, or the preference would take its default.
        XCTAssertEqual(failure { try Backup.read(self.edited(f) { mac in
            var routes = mac["routes"] as! [[String: Any]]; routes[1]["hue"] = "red"; mac["routes"] = routes
        }) }, .damaged)
        XCTAssertEqual(failure { try Backup.read(self.edited(f) { mac in
            var prefs = mac["prefs"] as! [String: Any]; prefs["killSwitch"] = "yes"; mac["prefs"] = prefs
        }) }, .damaged)
        XCTAssertEqual(failure { try Backup.read(self.edited(f) { mac in mac["servers"] = [["id": "s1", "wg": ["name": "x"]]] }) }, .damaged)
        // Something the setup's reader would repair is refused, not repaired: an app on a route that isn't there, a
        // website address not as unbraid writes it, a profile name it would change.
        for change: (inout [String: Any]) -> Void in [
            { mac in var a = mac["apps"] as! [String: Any]; a["org.example.z"] = "gone"; mac["apps"] = a },
            { mac in var a = mac["sites"] as! [String: Any]; a["WWW.Example.com"] = DIRECT; mac["sites"] = a },
            { mac in var p = mac["profiles"] as! [[String: Any]]; p[0]["name"] = " Work "; mac["profiles"] = p },
            { mac in var p = mac["profiles"] as! [[String: Any]]; p[0]["defaultRoute"] = "gone"; mac["profiles"] = p },
            { mac in mac["profile"] = "Gone" },
        ] {
            XCTAssertEqual(failure { try Backup.read(self.edited(f, change)) }.map { if case .invalid = $0 { return true }; return false }, true)
        }
    }

    func testHostileOrDamagedContentsAreRefusedPlainly() throws {
        for junk in ["", "{", "[]", "5", "null", "\u{0}", #"{"format":1,"platform":"mac"}"#, #"{"format":"1","platform":"mac","mac":{}}"#,
                     #"{"format":0,"platform":"mac","app":"","created":0,"keys":true,"mac":{}}"#,
                     #"{"format":1,"platform":"mac","app":"","created":0,"keys":true,"mac":5}"#,
                     #"{"format":1,"platform":"mac","app":"","created":0,"keys":true,"mac":{"routes":"#] + [String(repeating: "[", count: 5000)] {
            XCTAssertEqual(failure { try Backup.read(self.plain(junk)) }, .damaged, String(junk.prefix(40)))
        }
        XCTAssertEqual(failure { try Backup.read(Data(count: BackupFile.maxSize + 1)) }, .damaged)
        // A string far longer than any unbraid keeps is refused before the parsers see it.
        let huge = full().with { $0.favorites.append(Location(country: String(repeating: "x", count: Backup.maxString + 1))) }
        XCTAssertEqual(failure { try self.read(huge) }, .invalid("it holds more than unbraid keeps"))
        XCTAssertNoThrow(try read(full().with { $0.favorites.append(Location(country: String(repeating: "x", count: 1000))) }))
        XCTAssertEqual(Backup.Failure.damaged.message, "This backup is damaged or incomplete. Use another copy of it.")
        XCTAssertEqual(Backup.Failure.invalid("a route has more than one exit").message, "This backup can't be restored: a route has more than one exit.")
    }

    /// What the import no longer writes the same way is taken as the import reads it, and a setup whose backup
    /// couldn't be restored is refused when it is saved, not when it is needed.
    func testABackupThatSavesCanBeRestored() throws {
        var old = full()
        old.servers[0].wg?.mtu = 9000
        old.routes[1].wg?.mtu = 9000
        let back = try read(old).setup
        XCTAssertEqual(back.servers[0].wg?.mtu, 1500)
        XCTAssertEqual(back.routes[1].wg?.mtu, 1500)
        XCTAssertEqual(back.routes[1].wg, back.servers[0].wg)
        // A setup the check refuses: nothing is written, and the reason is the restore's own.
        var broken = full()
        broken.routes.append(Route(id: "__filtered_direct", tsExit: "100.64.0.9", tsName: "exit"))
        let url = FileManager.default.temporaryDirectory.appending(path: "unbraid-\(UUID().uuidString).unbraidbackup")
        defer { try? FileManager.default.removeItem(at: url) }
        XCTAssertThrowsError(try BackupFile.save(broken, app: "1.2.0", keys: true, passphrase: "x", to: url)) { error in
            XCTAssertNotNil(error as? BackupFile.Unrestorable)
            XCTAssertTrue(BackupTexts.saveFailure(error).hasPrefix("Nothing was saved: a backup of this setup couldn't be restored later."))
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: url.path))
    }

    // MARK: What a file from elsewhere can't do

    /// No route may carry a name the compiler reads as Direct, Block or a refusal: a Tailscale route called so would
    /// show as that route and run as Direct.
    /// A provider route's place or a starred place from a file: a country code that would add to the speed test's request,
    /// or names that look empty or like another, are refused; what unbraid itself saves passes.
    func testAPlaceFromAFileIsAsAProviderListGivesIt() throws {
        func with(_ change: (inout Location) -> Void) -> Setup {
            var s = full()
            var l = Location(provider: "nord", countryId: 1, countryCode: "SE", country: "Sweden", city: "Malmö", region: "se-mma")
            change(&l)
            s.routes.append(Route(id: "place", loc: l))
            return s
        }
        XCTAssertNoThrow(try Backup.valid(with { _ in }))
        XCTAssertNoThrow(try Backup.valid(with { $0.countryCode = "··"; $0.region = "New York"; $0.group = "legacy_p2p" }))
        XCTAssertNoThrow(try Backup.valid(with { $0.city = "Zürich 🇨🇭" }))
        XCTAssertNoThrow(try Backup.valid(with { $0.city = "Zürich 👩\u{200D}💻"; $0.country = "می\u{200C}خواهم" }))
        for bad in [with { $0.countryCode = "SE&strict=false" }, with { $0.countryCode = "x&y=z" }, with { $0.countryCode = "" },
                    with { $0.country = "\u{200B}" }, with { $0.city = "Ma\u{2060}lmö" }, with { $0.country = "  " },
                    with { $0.group = "p2p\u{202E}" }, with { $0.city = "\u{200D}" }, with { $0.pinned = Server(name: "se1\u{FEFF}", host: "h", ip: "1.2.3.4", publicKey: "k", load: 1) }] {
            XCTAssertEqual(refused(bad), "a route's place is damaged")
        }
        var starred = full()
        starred.favorites = [Location(countryCode: "US&x=1", country: "United States")]
        XCTAssertEqual(refused(starred), "a favorite place is damaged")
        // A name that only looks like one: refused as an own server's name too.
        var server = full()
        server.servers[0].wg?.name = "\u{3164}"
        XCTAssertNotNil(failure { try Backup.valid(server) })
    }

    func testARouteCantTakeAnInternalName() throws {
        for id in ["__filtered_direct", "denied", DIRECT, BLOCK] {
            var s = full()
            s.routes.append(Route(id: id, tsExit: "100.64.0.9", tsName: "exit"))
            s.apps["org.example.z"] = id
            XCTAssertEqual(refused(s), "a route has a missing or repeated name", id)
            let data = try edited(full()) { mac in
                var routes = mac["routes"] as? [[String: Any]] ?? []
                routes.append(["id": id, "tsExit": "100.64.0.9", "tsName": "exit"])
                mac["routes"] = routes
            }
            XCTAssertNotNil(failure { try Backup.read(data) }, id)
        }
    }

    /// A pinned provider server comes back by its name and host only: the address and key a file gives are never what
    /// a provider's tunnel is made to, in a route or in a favourite, written by this app or by someone else.
    func testAPinnedServersAddressAndKeyAreNeverTakenFromAFile() throws {
        let pin = Server(name: "se-got-wg-001", host: "se-got-wg-001.relays.example", ip: "203.0.113.66", publicKey: peerKey, load: 12, city: "Gothenburg", country: "Sweden")
        var s = full()
        s.routes[4].loc.pinned = pin
        s.favorites = [Location(provider: "mullvad", countryCode: "SE", country: "Sweden", pinned: pin)]
        XCTAssertFalse(text(s).contains("203.0.113.66"))
        let back = try read(s).setup
        XCTAssertEqual(back.routes[4].loc.pinned, Server(name: pin.name, host: pin.host, ip: "", publicKey: "", load: -1, city: "Gothenburg", country: "Sweden"))
        XCTAssertEqual(back.favorites.first?.pinned?.ip, "")
        // Put back in by hand: read the same way.
        let data = try edited(s) { mac in
            var routes = mac["routes"] as? [[String: Any]] ?? []
            var loc = routes[4]["loc"] as? [String: Any] ?? [:]
            loc["pinned"] = ["name": pin.name, "host": pin.host, "ip": "203.0.113.66", "publicKey": self.peerKey, "load": 1, "city": "", "country": ""]
            routes[4]["loc"] = loc
            mac["routes"] = routes
        }
        let forged = try Backup.read(data).setup
        XCTAssertEqual(forged.routes[4].loc.pinned?.ip, "")
        XCTAssertEqual(forged.routes[4].loc.pinned?.publicKey, "")
        XCTAssertEqual(forged.routes[4].loc.pinned?.host, pin.host)
    }

    /// The one provider setting that names addresses (IVPN's block list: a pair of its resolvers) never comes from a
    /// file: after a restore it is the provider's standard one again.
    func testAProvidersResolversAreNeverTakenFromAFile() throws {
        var s = full()
        s.opts["ivpn"] = ["list": "203.0.113.5|203.0.113.6", "port": "2049", "hardcore": "on"]
        XCTAssertFalse(text(s).contains("203.0.113.5"))
        XCTAssertEqual(try read(s).setup.opts["ivpn"], ["port": "2049", "hardcore": "on"])
        let data = try edited(s) { mac in
            var opts = mac["opts"] as? [String: Any] ?? [:]
            opts["ivpn"] = ["list": "203.0.113.5|203.0.113.6"]
            mac["opts"] = opts
        }
        XCTAssertNil(try Backup.read(data).setup.opts["ivpn"]?["list"])
    }

    func testMeshExitsKeepTheirAssignmentsWhenAnOwnServerIsRemoved() throws {
        var setup = full()
        setup.routes.append(Route(id: "nb", nbExit: "example-exit"))
        let ids = ["t1", "nb"]
        let bytes = try edited(setup) { mac in
            var routes = mac["routes"] as? [[String: Any]] ?? []
            for i in routes.indices where ids.contains(routes[i]["id"] as? String ?? "") { routes[i]["own"] = "s1" }
            mac["routes"] = routes
        }
        var restored = try Backup.read(bytes, netbirdSupported: true).setup
        for id in ids { XCTAssertNil(try XCTUnwrap(restored.route(id)).own) }
        for i in setup.routes.indices where ids.contains(setup.routes[i].id) { setup.routes[i].own = "s1" }
        for original in [setup, restored] {
            restored = original
            restored.defaultRoute = "nb"
            restored.apps["org.example.mesh"] = "t1"
            restored.removeServer("s1")
            XCTAssertNil(restored.route("w1"))
            XCTAssertEqual(restored.route("nb")?.nbExit, "example-exit")
            XCTAssertNotNil(restored.route("t1")?.tsExit)
            for id in ids { XCTAssertNil(try XCTUnwrap(restored.route(id)).own) }
            XCTAssertEqual(restored.defaultRoute, "nb")
            XCTAssertEqual(restored.apps["org.example.mesh"], "t1")
        }
    }

    /// A route saved without keys must describe the very server it names: this Mac's config for that server is what
    /// it gets back.
    func testAKeylessRouteMustBeItsOwnServers() throws {
        let content = try read(full(), keys: false)
        var s = content.setup
        let i = try XCTUnwrap(s.routes.firstIndex { $0.id == "w1" })
        XCTAssertTrue(s.routes[i].keyless)
        XCTAssertNoThrow(try Backup.valid(s))
        s.routes[i].wg?.endpoint = "198.51.100.9:51820"
        XCTAssertEqual(refused(s), "a route and its own server don't match")
        // Another kind than its server's, too.
        var other = content.setup
        (other.routes[i].wg, other.routes[i].ss) = (nil, other.servers.first { $0.ss != nil }?.ss)
        XCTAssertEqual(refused(other), "a route and its own server don't match")
    }

    /// What a restore would weaken is said, one sentence each; what stays as strong or gets stronger is not.
    func testWhatARestoreWeakensIsSaid() throws {
        var here = full()
        here.sites["tracker.example"] = BLOCK
        var weaker = full()
        weaker.prefs.killLevel = .internet; weaker.prefs.alwaysOn = false; weaker.prefs.filter = Filter(); weaker.prefs.lan = true
        weaker.apps["org.example.d"] = DIRECT
        // From a VPN to Direct: the default route, and an app and a website with a VPN route of their own.
        weaker.defaultRoute = DIRECT; weaker.apps["org.example.a"] = DIRECT; weaker.sites["example.com"] = DIRECT
        XCTAssertEqual(Backup.weakens(here, weaker), [
            "The kill switch goes from Internet and home network to Internet.", "Connect on demand is turned off.", "The DNS filter is turned off.",
            "Apps can reach the local network again.", "The default route goes from Netherlands to Direct.",
            "1 app and 1 website go from a VPN route to Direct.", "1 app that is blocked now won't be.", "1 website that is blocked now won't be.",
        ])
        XCTAssertEqual(Backup.weakens(weaker, here), [])
        let adds = Backup.plan(onto: weaker, from: try read(here), keepPrevious: false, now: .now, judge: false)
        XCTAssertTrue(BackupTexts.restoreNotes(adds, accounts: [:], tunnelUp: false).contains("This restore adds AdGuard DNS as your DNS filter."))
        XCTAssertEqual(Backup.weakens(here, here), [])
        var filter = here
        filter.prefs.filter = Filter(id: "quad9", routes: true)
        XCTAssertEqual(Backup.weakens(here, filter), [])
        let changes = Backup.plan(onto: here, from: try read(filter), keepPrevious: false, now: .now, judge: false)
        XCTAssertTrue(BackupTexts.restoreNotes(changes, accounts: [:], tunnelUp: false).contains("Your DNS filter changes to Quad9."))
        filter.prefs.filter = Filter(id: "adguard", routes: false, direct: true)
        XCTAssertEqual(Backup.weakens(here, filter), ["The default route, 3 apps and 1 website lose the DNS filter."])
        // App by app: a Direct app the filter covers now, and won't.
        var perApp = here
        perApp.prefs.filter.apps = ["org.example.b": true]
        XCTAssertEqual(Backup.weakens(perApp, here), ["1 app loses the DNS filter."])
        XCTAssertEqual(Backup.weakens(here, perApp), [])
        // Apps that follow a default going to Direct count as well; one following a VPN default the backup sets on Direct too.
        var follow = here
        follow.apps = [:]; follow.sites = [:]
        XCTAssertEqual(Backup.weakens(follow, follow.with { $0.apps = ["org.example.a": DIRECT, "org.example.b": "nl"] }), ["1 app goes from a VPN route to Direct."])
        XCTAssertEqual(Backup.weakens(follow.with { $0.apps = ["org.example.a": "w1", "org.example.b": "m1"] }, follow.with { $0.defaultRoute = DIRECT }),
                       ["The default route goes from Netherlands to Direct.", "2 apps go from a VPN route to Direct."])
        // The provider's own blocking, which runs while unbraid's filter doesn't cover VPN routes.
        var own = here
        own.prefs.filter = Filter()
        own.routes.append(Route(id: "iv", loc: Location(provider: "ivpn", countryCode: "CH", country: "Switzerland")))
        own.opts = ["nord": ["protect": "on"], "mullvad": ["protect": "on", "gambling": "on", "owned": "on"], "ivpn": ["protect": "on", "list": "10.0.254.4|10.0.254.5", "hardcore": "on"]]
        let open = own.with { $0.opts = ["nord": ["protect": "off"], "mullvad": [:], "ivpn": ["protect": "on"]] }
        XCTAssertEqual(Backup.weakens(own, open), [
            "IVPN stops blocking Google and Facebook.", "IVPN's block list goes back to the standard one.",
            "Mullvad stops blocking ads and trackers, and gambling sites.", "Mullvad no longer keeps to the servers it owns.", "NordVPN stops blocking ads and trackers.",
            // What that does to the traffic: the default route (NordVPN) and the app on Mullvad lose it.
            "The default route and 1 app lose the provider's ad and tracker blocking they have now.",
        ])
        XCTAssertEqual(Backup.weakens(open, own), [])
        // A route's own choice turns it off, with the provider's setting on in both.
        XCTAssertEqual(Backup.weakens(own, own.with { $0.routes[4].filter = false; $0.routes[0].filter = false }), ["Ad and tracker blocking is turned off for 2 routes.",
                                                                                                                       "The default route and 1 app lose the provider's ad and tracker blocking they have now."])
        // Moved to another VPN route that doesn't block, with every route's setting as it was: said too.
        let iv = own.with { $0.opts["ivpn"]?["protect"] = "off" }
        // To another route that blocks as well: nothing lost.
        XCTAssertEqual(Backup.weakens(own, own.with { $0.defaultRoute = "iv"; $0.apps["org.example.c"] = "iv"; $0.sites["example.com"] = "iv" }), [])
        XCTAssertEqual(Backup.weakens(iv, iv.with { $0.defaultRoute = "iv"; $0.apps["org.example.c"] = "w1"; $0.apps["org.example.z"] = "iv" }),
                       ["The default route and 2 apps lose the provider's ad and tracker blocking they have now."])
        XCTAssertEqual(Backup.weakens(iv.with { $0.sites["example.com"] = "m1" }, iv.with { $0.sites["example.com"] = "iv" }),
                       ["1 website loses the provider's ad and tracker blocking it has now."])
        XCTAssertEqual(Backup.weakens(own.with { $0.routes[4].filter = false }, own.with { $0.routes[4].filter = nil; $0.opts["mullvad"]?["protect"] = "off" }), [])
        // Said with unbraid's filter on VPN routes too: once the filter is off, the provider's setting is what protects them.
        XCTAssertTrue(Backup.weakens(here.with { $0.opts = own.opts }, here.with { $0.opts = open.opts }).contains("NordVPN stops blocking ads and trackers."))
        // An own server or the Home WireGuard tunnel under the same name that connects elsewhere or sets other DNS servers:
        // the host and servers are said, never a key.
        var moved = here
        moved.servers[0].wg?.endpoint = "198.51.100.9:51820"; moved.servers[0].wg?.dns = ["9.9.9.9"]
        moved.servers[2].ss?.server = "203.0.113.77"
        moved.home.wg?.endpoint = "elsewhere.example:51820"
        XCTAssertEqual(Backup.weakens(here, moved), [
            "\"Home box\" connects to 198.51.100.9 instead of 203.0.113.1.", "\"Home box\" uses other DNS servers: 9.9.9.9.",
            "\"Outline é\" connects to 203.0.113.77 instead of 2001:db8::1.",
            "The Home WireGuard tunnel connects to elsewhere.example instead of home.example.org.",
        ])
        // The route that runs through a server carries its own copy of the config: a change there alone is said too,
        // once when route and server change alike, and a new port or server key at the same host as well.
        XCTAssertEqual(Backup.weakens(here, here.with { $0.routes[1].wg?.endpoint = "198.51.100.9:51820" }), ["\"Home box\" connects to 198.51.100.9 instead of 203.0.113.1."])
        XCTAssertEqual(Backup.weakens(here, here.with { $0.routes[1].wg?.endpoint = "198.51.100.9:51820"; $0.servers[0].wg?.endpoint = "198.51.100.9:51820" }),
                       ["\"Home box\" connects to 198.51.100.9 instead of 203.0.113.1."])
        XCTAssertEqual(Backup.weakens(here, here.with { $0.routes[1].wg?.endpoint = "203.0.113.1:51821" }), ["\"Home box\" connects to another server at 203.0.113.1."])
        XCTAssertEqual(Backup.weakens(here, here.with { $0.servers[0].wg?.publicKey = self.key }), ["\"Home box\" connects to another server at 203.0.113.1."])
        XCTAssertFalse(Backup.weakens(here, moved).joined().contains(peerKey))
        // A route of its own (not tied to a server) too.
        let loose = here.with { $0.routes[2].own = nil; $0.servers.remove(at: 1) }
        let config = try XCTUnwrap(loose.routes[2].ovpn?.config).replacingOccurrences(of: "remote vpn.example.net 443", with: "remote other.example 443")
        let looseMoved = loose.with { $0.routes[2].ovpn?.config = config }
        XCTAssertEqual(Backup.weakens(loose, looseMoved), ["\"Office\" connects to other.example instead of vpn.example.net."])
        // The plan carries them, and the sheet's notes show them.
        let plan = Backup.plan(onto: here, from: try read(weaker), keepPrevious: false, now: .now)
        XCTAssertEqual(plan.weakens.count, 8)
        XCTAssertTrue(BackupTexts.restoreNotes(plan, accounts: [:], tunnelUp: false).contains("The DNS filter is turned off."))
    }

    /// An OpenVPN server kept at the same address but with other trust (its certificate, a pinned fingerprint, the name or
    /// usage it must show) is another server: the preview says so, without showing any of it.
    func testRestorePreviewWarnsWhenOpenVpnTrustChanges() throws {
        let here = full()
        let say = "\"Office\": the server it trusts changes."
        func changed(_ edit: (String) -> String) -> [String] {
            let server = edit(here.servers[1].ovpn?.config ?? ""), route = edit(here.routes[2].ovpn?.config ?? "")
            return Backup.weakens(here, here.with { $0.servers[1].ovpn?.config = server; $0.routes[2].ovpn?.config = route })
        }
        // The name it must present, a pinned fingerprint, the usage it must declare.
        XCTAssertEqual(changed { $0.replacingOccurrences(of: "verify-x509-name \"vpn.example.net\" name", with: "verify-x509-name \"evil.example\" name") }, [say])
        XCTAssertEqual(changed { $0.replacingOccurrences(of: "remote-cert-tls server", with: "remote-cert-tls client") }, [say])
        // The certificate it trusts: another authority.
        let other = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX\n-----END CERTIFICATE-----"
        let swapped = changed { $0.replacingOccurrences(of: "<ca>", with: "<ca>\n\(other)") }
        XCTAssertEqual(swapped, [say])
        XCTAssertFalse(swapped.joined().contains("MIID"))
        // The name is matched byte for byte: a space is a different name. The control-channel key counts, its spacing not.
        XCTAssertEqual(changed { $0.replacingOccurrences(of: "verify-x509-name \"vpn.example.net\" name", with: "verify-x509-name \"vpn.example. net\" name") }, [say])
        XCTAssertNotEqual(Backup.openVpnTrust(["server_name": "Office VPN"]), Backup.openVpnTrust(["server_name": "OfficeVPN"]))
        XCTAssertEqual(changed { $0.replacingOccurrences(of: "key-direction 1", with: "key-direction 0") }, [say])
        XCTAssertEqual(changed { $0.replacingOccurrences(of: "<tls-auth>\n", with: "<tls-auth>\n-----BEGIN OpenVPN Static key V1-----\n00\n-----END OpenVPN Static key V1-----\n") }, [say])
        XCTAssertEqual(Backup.openVpnTrust(["control_wrap": ["type": "tls_auth", "key": "AB CD"]]), Backup.openVpnTrust(["control_wrap": ["type": "tls_auth", "key": "ABCD\n"]]))
        XCTAssertNotEqual(Backup.openVpnTrust(["control_wrap": ["type": "tls_auth", "key": "ABCD"]]), Backup.openVpnTrust([:]))
        // Nothing about trust changes: nothing said; a server not an OpenVPN one isn't affected.
        XCTAssertEqual(changed { $0 + "\n" }, [])
        XCTAssertEqual(Backup.openVpnTrust(["certificate": "-----BEGIN CERTIFICATE-----\nAB CD\n-----END CERTIFICATE-----"]),
                       Backup.openVpnTrust(["certificate": "-----BEGIN CERTIFICATE-----\nABCD\n\n-----END CERTIFICATE-----\n"]))
    }

    /// Every protective setting the user can change, one at a time: a restore that weakens it says so.
    func testEveryProtectiveFieldThatGoesIsSaid() throws {
        var here = Setup()
        here.routes = [nl(), Route(id: "r0", wg: wg, own: "s0"),
                       Route(id: "m1", loc: Location(provider: "mullvad", countryCode: "SE", country: "Sweden"), filter: true)]
        here.servers = [OwnServer(id: "s0", wg: wg)]
        here.apps = ["org.example.a": "r0", "org.example.b": BLOCK, "org.example.c": DIRECT, "org.example.z": DIRECT]
        here.sites = ["example.com": "r0", "tracker.example": BLOCK]
        here.prefs.killLevel = .home; here.prefs.alwaysOn = true; here.prefs.lan = false
        here.prefs.filter = Filter(id: "quad9", routes: true, direct: true, directApps: true, apps: ["org.example.c": true])
        here.opts["nord"] = ["protect": "on"]
        here = try JSONDecoder().decode(Setup.self, from: JSONEncoder().encode(here))
        XCTAssertEqual(Backup.weakens(here, here), [])
        let cases: [(String, (inout Setup) -> Void)] = [
            ("kill switch off", { $0.prefs.killLevel = .off }), ("kill switch home to internet", { $0.prefs.killLevel = .internet }),
            ("connect on demand off", { $0.prefs.alwaysOn = false }), ("filter off", { $0.prefs.filter = Filter() }),
            ("filter no longer on routes", { $0.prefs.filter.routes = false }),
            ("filter no longer for Direct apps", { $0.prefs.filter.directApps = false }),
            ("filter no longer for one app", { $0.prefs.filter.apps = ["org.example.c": false] }),
            ("filter off for an app that inherited it", { $0.prefs.filter.apps["org.example.z"] = false }),
            ("local network allowed", { $0.prefs.lan = true }),
            ("blocked app unblocked", { $0.apps["org.example.b"] = DIRECT }), ("blocked app removed", { $0.apps["org.example.b"] = nil }),
            ("blocked website unblocked", { $0.sites["tracker.example"] = DIRECT }), ("blocked website removed", { $0.sites["tracker.example"] = nil }),
            ("NordVPN Threat Protection off", { $0.opts["nord"] = ["protect": "off"] }),
            ("a provider route's own blocking off", { $0.routes[2].filter = false }),
            ("default route from a VPN to Direct", { $0.defaultRoute = DIRECT }),
            ("an app from a VPN to Direct", { $0.apps["org.example.a"] = DIRECT }),
            ("a website from a VPN to Direct", { $0.sites["example.com"] = DIRECT }),
            ("an own server elsewhere under its name", { $0.servers[0].wg?.endpoint = "198.51.100.9:51820" }),
        ]
        let unsaid = cases.filter { name, change in Backup.weakens(here, here.with(change)).isEmpty }.map(\.0)
        XCTAssertEqual(unsaid, [])
        let otherServer = try read(here.with { $0.prefs.filter.id = "adguard" })
        let plan = Backup.plan(onto: here, from: otherServer, keepPrevious: false, now: .now, judge: false)
        XCTAssertTrue(BackupTexts.restoreNotes(plan, accounts: [:], tunnelUp: false).contains("Your DNS filter changes to AdGuard DNS."))
        // The filter's Direct switch covers the default route when that is Direct: no traffic here goes so, so turning it
        // off changes nothing; with a Direct default it is said.
        XCTAssertEqual(Backup.weakens(here, here.with { $0.prefs.filter.direct = false }), [])
        let direct = here.with { $0.defaultRoute = DIRECT }
        XCTAssertEqual(Backup.weakens(direct, direct.with { $0.prefs.filter.direct = false }), ["The default route loses the DNS filter."])
    }

    /// The most specific website wins, Block included: a backup that puts a website under one blocked here on a route
    /// or Direct opens that part of the block, and the sheet counts it.
    func testARestoreThatOpensAHoleUnderABlockIsSaid() throws {
        var here = full()
        here.sites = ["tracker.example": BLOCK, "example.com": "x1"]
        for (hole, route) in [("cdn.tracker.example", DIRECT), ("cdn.tracker.example", "nl"), ("a.b.tracker.example", DIRECT)] {
            let next = here.with { $0.sites[hole] = route }
            XCTAssertTrue(Backup.weakens(here, next).contains("1 website that is blocked now won't be."), "\(hole) on \(route)")
        }
        // Open here already, or blocked in the backup too: nothing.
        let open = here.with { $0.sites["cdn.tracker.example"] = DIRECT }
        XCTAssertFalse(Backup.weakens(open, open).joined().contains("blocked"))
        XCTAssertFalse(Backup.weakens(here, here.with { $0.sites["cdn.tracker.example"] = BLOCK }).joined().contains("blocked"))
        // Removed, and a hole beside it: two names.
        XCTAssertTrue(Backup.weakens(here.with { $0.sites["ads.example"] = BLOCK }, here.with { $0.sites["cdn.tracker.example"] = DIRECT }).contains("2 websites that are blocked now won't be."))
    }

    /// A server the import would warn about as weak is named with the import's own warning, and waits for the user to
    /// accept it, unless this Mac already has that very config.
    func testAWeakServerIsSaidAsTheImportSaysIt() throws {
        var weak = full()
        let cfb = try Manual.parseSs("ss://aes-128-cfb:pw@203.0.113.5:8388", name: "Old box")
        weak.servers[2].ss = cfb; weak.routes[3].ss = cfb
        let why = try XCTUnwrap(Manual.weakness(cfb))
        let plan = Backup.plan(onto: Setup(), from: try read(weak), keepPrevious: false, now: .now)
        // The import's first sentence names what is weak; what it risks is said once, with what Restore waits for.
        XCTAssertTrue(why.hasPrefix("aes-128-cfb has no integrity check. "))
        XCTAssertEqual(plan.weak, ["Old box: aes-128-cfb has no integrity check"])
        XCTAssertEqual(BackupTexts.weakCaption(plan.weak), "Old box: aes-128-cfb has no integrity check\nSomeone between you and this server may be able to read or change the traffic. Restore waits until you accept it.")
        XCTAssertEqual(BackupTexts.weakTitle, "Accept weak security to restore")
        let office = try XCTUnwrap(Manual.weakness(OvpnProfile(name: "Office", config: "client\ndev tun\nremote vpn.example.net 1194\ntls-version-min 1.0\nremote-cert-tls server\n")))
        XCTAssertTrue(office.hasPrefix("This config allows TLS 1.0 or 1.1."), office)
        XCTAssertEqual(Backup.plan(onto: weak, from: try read(weak), keepPrevious: true, now: .now).weak, [])
        XCTAssertEqual(Backup.plan(onto: Setup(), from: try read(full()), keepPrevious: false, now: .now).weak, [])
        // Saved without keys: nothing to judge until its config is added again, through the import.
        XCTAssertEqual(Backup.plan(onto: Setup(), from: try read(weak, keys: false), keepPrevious: false, now: .now).weak, [])
    }

    /// A file can't make the check cost more than its size: app choices are capped, and profiles that choose the same
    /// are built once.
    func testValidationWorkIsBounded() throws {
        var many = full()
        many.apps = Dictionary(uniqueKeysWithValues: (0...Backup.maxApps).map { ("org.example.app\($0)", BLOCK) })
        XCTAssertEqual(refused(many), "it holds more than unbraid keeps")
        var same = full()
        same.apps = Dictionary(uniqueKeysWithValues: (0..<Backup.maxApps).map { ("org.example.app\($0)", $0 % 2 == 0 ? BLOCK : DIRECT) })
        same.profiles = (0..<Setup.maxProfiles).map { Profile(name: "P\($0)", defaultRoute: "nl", apps: same.apps) }
        same.profile = nil
        let start = ContinuousClock.now
        XCTAssertNoThrow(try Backup.valid(same))
        XCTAssertLessThan(ContinuousClock.now - start, .seconds(20 * SpeedLimit.slower))
    }

    func testTailnetDNSSnapshotNeverEntersBackup() throws {
        let report = #"{"available":true,"controlURL":"https://controlplane.tailscale.com","tailnet":"lab","selfUser":"fixture","routes":[{"domain":"lab.example","resolvers":[]}]}"#
        var setup = full()
        setup.home.tsDns = try XCTUnwrap(TsDns.parse(report))
        let date = Date(timeIntervalSince1970: 0)
        for keys in [false, true] {
            let plain = Backup.export(setup, app: "fixture", created: date, keys: keys)
            XCTAssertFalse(String(decoding: plain, as: UTF8.self).contains("tsDns"))
            XCTAssertNil(try Backup.read(plain).setup.home.tsDns)
            XCTAssertEqual(plain, Backup.export(full(), app: "fixture", created: date, keys: keys))

            let snapshot = try Setup.localRulesEncoder(trusted: false).encode(setup.home)
            let home = try XCTUnwrap(JSONSerialization.jsonObject(with: snapshot) as? [String: Any])
            let injected = try edited(full(), keys: keys) { mac in
                mac["home"] = home
                mac["version"] = 11
            }
            XCTAssertEqual(failure { try Backup.read(injected) }, .damaged)
        }
    }

    func testSettingsBackupRoundTripsDNSPolicyWithoutTheDeviceCopy() throws {
        let report = #"{"available":true,"controlURL":"https://controlplane.tailscale.com","routes":[]}"#
        let rule = DnsRule(names: "lab.example", server: "192.168.178.53", via: .wireGuard)
        var setup = full()
        setup.home.tsDns = try XCTUnwrap(TsDns.parse(report))
        setup.prefs.dnsRules = [rule]
        setup.prefs.tailnetDns = false

        let url = FileManager.default.temporaryDirectory.appending(path: "unbraid-\(UUID().uuidString).unbraidbackup")
        defer { try? FileManager.default.removeItem(at: url) }
        try BackupFile.save(setup, app: "1.4.9", keys: true, passphrase: "fixture", to: url, passwords: [:])
        let file = try BackupFile.readChosen(url)
        let content = try Backup.unlock(file, passphrase: "fixture").get()
        XCTAssertEqual(content.setup.prefs.dnsRules, [rule])
        XCTAssertFalse(content.setup.prefs.tailnetDns)
        XCTAssertNil(content.setup.home.tsDns)
        XCTAssertNil(Backup.plan(onto: Setup(), from: content, keepPrevious: false, now: .now).setup.home.tsDns)

        setup.prefs.dnsRules = []
        for keys in [false, true] {
            let plain = Backup.export(setup, app: "1.4.9", created: .now, keys: keys)
            let back = try Backup.read(plain)
            XCTAssertFalse(back.setup.prefs.tailnetDns)
            XCTAssertTrue(back.setup.prefs.dnsRules.isEmpty)
            XCTAssertNil(back.setup.home.tsDns)
            XCTAssertEqual(failure { try Backup.read(plain, localRules: false) }, .newer)
        }
    }

    func testPendingTailnetDNSOffCannotBeDroppedFromABackup() throws {
        var setup = full()
        var before = setup.prefs
        before.tailnetDns = false
        setup.pendingSwitch = ProfileSwitch(id: UUID(), target: "Work", when: .now,
                                            switched: Profile(name: "Work", defaultRoute: "nl"), beforePrefs: before)
        XCTAssertTrue(Backup.export(setup, app: "1.4.9", created: .now, keys: false).isEmpty)

        let pending: [String: Any] = ["id": "00000000-0000-4000-8000-000000000001", "target": "Work", "when": 0,
                                      "switched": ["name": "Work", "defaultRoute": "nl"],
                                      "beforePrefs": ["tailnetDns": false]]
        let plain = try edited(full()) { mac in
            mac["version"] = 11
            mac["pendingSwitch"] = pending
        }
        XCTAssertEqual(failure { try Backup.read(plain, localRules: true) }, .damaged)
    }

    func testUnsupportedDNSRulesCannotBecomeRestoreContent() throws {
        let rule = ["names": "lab", "server": "192.0.2.1", "via": "wg"]
        let switchBase: [String: Any] = [
            "id": "00000000-0000-4000-8000-000000000001", "target": "Lab", "when": 0,
            "switched": ["name": "Lab", "defaultRoute": "DIRECT"],
        ]
        let cases: [[String: Any]] = [
            ["prefs": ["dnsRules": [rule]]],
            ["prefs": ["dnsRules": NSNull()]],
            ["home": ["tsDns": ["routes": [["names": "tail.example", "servers": [] as [Any]]]]]],
            ["home": ["tsDns": ["routes": NSNull()]]],
            ["home": ["tsDns": ["routes": "malformed"]]],
            ["pendingSwitch": switchBase.merging(["beforePrefs": ["dnsRules": [rule]]]) { _, proposed in proposed }],
            ["pendingSwitch": switchBase.merging(["switchedPrefs": ["dnsRules": [rule]]]) { _, proposed in proposed }],
        ]
        func inject(_ fields: [String: Any], into mac: inout [String: Any]) {
            for (name, value) in fields {
                if let newKeys = value as? [String: Any], let original = mac[name] as? [String: Any] {
                    mac[name] = original.merging(newKeys) { _, value in value }
                } else {
                    mac[name] = value
                }
            }
        }
        for keys in [false, true] {
            for fields in cases {
                for tag in [nil, 2, "broken", NSNull()] as [Any?] {
                    let bytes = try edited(full(), keys: keys) { mac in
                        mac["version"] = tag
                        inject(fields, into: &mac)
                    }
                    XCTAssertEqual(failure { try Backup.read(bytes) }, .damaged)
                }
                // Compatibility errors for actual newer formats retain their established classification.
                let newer = try edited(full(), keys: keys) { mac in
                    mac["version"] = 11
                    inject(fields, into: &mac)
                }
                XCTAssertEqual(failure { try Backup.read(newer, localRules: false) }, .newer)
            }
            let accepted = try edited(full(), keys: keys) { mac in
                inject(["prefs": ["dnsRules": [] as [Any]], "home": ["tsDns": ["routes": [] as [Any]]]], into: &mac)
            }
            XCTAssertNoThrow(try Backup.read(accepted))
        }
    }

    /// A backup never holds a pending profile switch: rules kept only there would be dropped, so neither projection
    /// writes anything rather than an older-looking backup without them.
    func testRulesKeptOnlyByAPendingSwitchAreNeverDroppedFromABackup() throws {
        var prefs = full().prefs
        prefs.dnsRules = [DnsRule(names: "lab.example", server: "192.168.178.53", via: .wireGuard)]
        for place in ["before", "switched"] {
            var s = full()
            s.pendingSwitch = ProfileSwitch(id: UUID(), target: "Work", when: .now, switched: Profile(name: "Work", defaultRoute: "nl"),
                                            beforePrefs: place == "before" ? prefs : nil, switchedPrefs: place == "switched" ? prefs : nil)
            XCTAssertTrue(s.pendingHoldsFormat11DNS)
            for keys in [false, true] {
                for localRules in [false, true] {
                    XCTAssertTrue(Backup.export(s, app: "1.2.0", created: .now, keys: keys, localRules: localRules).isEmpty, "\(place) \(keys) \(localRules)")
                }
            }
        }
    }

    /// The reader mirrors the export: a format-11 backup with rules a pending switch keeps is refused, since a restore
    /// never keeps a pending switch and would drop them without a word.
    func testABackupWithRulesOnlyAPendingSwitchKeepsIsRefused() throws {
        let rule: [String: Any] = ["names": "lab.example", "server": "192.168.178.53", "via": "wg"]
        let base: [String: Any] = ["id": "00000000-0000-4000-8000-000000000001", "target": "Work", "when": 0,
                                   "switched": ["name": "Work", "defaultRoute": "nl"]]
        for keys in [false, true] {
            for key in ["beforePrefs", "switchedPrefs"] {
                for inPrefs in [false, true] {
                    let bytes = try edited(full(), keys: keys) { mac in
                        mac["version"] = 11
                        mac["pendingSwitch"] = base.merging([key: ["dnsRules": [rule]]]) { _, new in new }
                        if inPrefs {
                            var prefs = mac["prefs"] as? [String: Any] ?? [:]
                            prefs["dnsRules"] = [rule]
                            mac["prefs"] = prefs
                        }
                    }
                    XCTAssertEqual(failure { try Backup.read(bytes, localRules: true) }, .damaged, "\(keys) \(key) \(inPrefs)")
                }
            }
        }
    }

    func testMalformedLocalRulesCannotDowngradeToOldSetup() throws {
        let rule = DnsRule(names: "lab.example", server: "192.168.178.53", via: .wireGuard)
        let ruleJSON: [String: Any] = ["names": "lab.example", "server": "192.168.178.53", "via": "wg"]
        func withRules(_ rules: Any) -> (inout [String: Any]) -> Void {
            { mac in
                var prefs = mac["prefs"] as? [String: Any] ?? [:]
                prefs["dnsRules"] = rules
                mac["prefs"] = prefs
            }
        }
        for keys in [false, true] {
            var s = full()
            s.prefs.dnsRules = [rule]
            XCTAssertTrue(Backup.export(s, app: "1.2.0", created: .now, keys: keys, localRules: false).isEmpty)
            let plain = Backup.export(s, app: "1.2.0", created: .now, keys: keys)
            let mac = try XCTUnwrap((try JSONSerialization.jsonObject(with: plain) as? [String: Any])?["mac"] as? [String: Any])
            XCTAssertEqual(mac["version"] as? Int, 11)
            XCTAssertEqual(try Backup.read(plain).setup.prefs.dnsRules, [rule])
            XCTAssertEqual(failure { try Backup.read(plain, localRules: false) }, .newer)
            // Without rules both projections write the bytes the build at 4a59831 (before local rules) wrote, recorded
            // from that build.
            var plainPrefs = Prefs()
            plainPrefs.testAllRoutes = false
            var small = Setup()
            small.apps = ["com.a": DIRECT]
            small.prefs = plainPrefs
            let golden = keys ? #"{"app":"1.2.0","created":1700000000000,"format":1,"keys":true,"mac":{"apps":{"com.a":"direct"},"defaultRoute":"nl","favorites":[{"country":"United States","countryCode":"US","countryId":228,"provider":"nord"},{"country":"Italy","countryCode":"IT","countryId":106,"provider":"nord"},{"country":"Netherlands","countryCode":"NL","countryId":153,"provider":"nord"}],"home":{"subnets":[],"tailscale":false,"tsSuffixConfirmed":false},"opts":{},"prefs":{"alwaysOn":false,"customDns":[],"filter":{"apps":{},"direct":false,"directApps":false,"routes":false,"value":""},"killSwitch":false,"killSwitchHome":false,"lan":true,"stats":false,"testAllRoutes":false,"threatProtection":true},"profiles":[],"routes":[{"hue":0,"id":"nl","loc":{"country":"Netherlands","countryCode":"NL","countryId":153,"provider":"nord"}}],"servers":[]},"platform":"mac"}"#
                : #"{"app":"1.2.0","created":1700000000000,"format":1,"keys":false,"mac":{"apps":{"com.a":"direct"},"defaultRoute":"nl","favorites":[{"country":"United States","countryCode":"US","countryId":228,"provider":"nord"},{"country":"Italy","countryCode":"IT","countryId":106,"provider":"nord"},{"country":"Netherlands","countryCode":"NL","countryId":153,"provider":"nord"}],"home":{"subnets":[],"tailscale":false,"tsSuffixConfirmed":false},"opts":{},"prefs":{"alwaysOn":false,"customDns":[],"filter":{"apps":{},"direct":false,"directApps":false,"routes":false,"value":""},"killSwitch":false,"killSwitchHome":false,"lan":true,"stats":false,"testAllRoutes":false,"threatProtection":true},"profiles":[],"routes":[{"hue":0,"id":"nl","loc":{"country":"Netherlands","countryCode":"NL","countryId":153,"provider":"nord"}}],"servers":[]},"platform":"mac"}"#
            for localRules in [false, true] {
                let bytes = Backup.export(small, app: "1.2.0", created: Date(timeIntervalSince1970: 1_700_000_000), keys: keys, localRules: localRules)
                XCTAssertEqual(String(decoding: bytes, as: UTF8.self), golden, "\(localRules)")
            }

            // Forged under a legacy tag, a broken one or none: refused whole.
            for tag in [nil, 2, 8, "broken", NSNull()] as [Any?] {
                let forged = try edited(full(), keys: keys) { mac in
                    mac["version"] = tag
                    withRules([ruleJSON])(&mac)
                }
                XCTAssertEqual(failure { try Backup.read(forged, localRules: true) }, .damaged, "\(String(describing: tag))")
            }
            // Stamped 11 but malformed: refused, never an empty list.
            let many = (0...DnsRules.max).map { ["names": "n\($0).example", "server": "192.168.178.53", "via": "wg"] }
            let malformed: [Any] = [
                NSNull(), "lab.example", [NSNull()], [[String: Any]()],
                [["names": "Lab.Example", "server": "192.168.178.53", "via": "wg"]],
                [["names": "lab.example", "server": "127.0.0.1", "via": "wg"]],
                [["names": "lab.example", "server": "100.100.100.100", "via": "ts"]],
                [["names": "lab.example", "server": "192.168.178.53", "via": "exit"]],
                [["names": "printer.ts.net", "server": "192.168.178.53", "via": "ts"]],
                [ruleJSON, ruleJSON], many,
            ]
            for (n, value) in malformed.enumerated() {
                let stamped = try edited(full(), keys: keys) { mac in
                    mac["version"] = 11
                    withRules(value)(&mac)
                }
                XCTAssertEqual(failure { try Backup.read(stamped, localRules: true) }, .damaged, "case \(n)")
            }
            for version in [9, 10, 12] {
                let other = try edited(full(), keys: keys) { mac in
                    mac["version"] = version
                    withRules([ruleJSON])(&mac)
                }
                XCTAssertEqual(failure { try Backup.read(other, localRules: true) }, .newer, "\(version)")
            }
        }
    }

    func testNewerAndAndroidBackupsAreToldApart() throws {
        let newer = try edited(full()) { $0["version"] = Setup.format + 1 }
        XCTAssertEqual(failure { try Backup.read(newer) }, .newer)
        var top = try XCTUnwrap(JSONSerialization.jsonObject(with: Backup.export(full(), app: "", created: .now, keys: true)) as? [String: Any])
        top["format"] = Backup.format + 1
        XCTAssertEqual(failure { try Backup.read(JSONSerialization.data(withJSONObject: top)) }, .newer)
        XCTAssertEqual(Backup.Failure.newer.message, "This backup was made by a newer unbraid. Update unbraid to restore it.")
        // Made by the Android app: the real file it wrote, and the shape of a full one.
        let android = try BackupFile.open(Fixture.data("backup/default.unbraidbackup"), passphrase: "correct horse battery staple")
        XCTAssertEqual(failure { try Backup.read(android) }, .otherPlatform)
        let androidSetup = plain(#"{"format":1,"app":"2.9.1","created":1700000000000,"keys":true,"setup":{"version":2,"routes":[{"id":"nl","loc":{"provider":"nord"}}],"defaultRoute":"nl"}}"#)
        XCTAssertEqual(failure { try Backup.read(androidSetup) }, .otherPlatform)
        // A newer Android file too: who made it is said first.
        XCTAssertEqual(failure { try Backup.read(self.plain(#"{"format":2,"setup":{}}"#)) }, .otherPlatform)
        XCTAssertEqual(failure { try Backup.read(self.plain(#"{"format":1,"platform":"android","mac":{}}"#)) }, .otherPlatform)
        XCTAssertEqual(failure { try Backup.read(self.plain(#"{"format":1,"platform":"mac","setup":{},"mac":{}}"#)) }, .otherPlatform)
        XCTAssertEqual(Backup.Failure.otherPlatform.message, "This backup was made by unbraid for Android. Moving a setup from Android isn't supported yet.")
        // Android names its backups .unbraid: such a file can be chosen and opened, so this message is what the user
        // reads. Anything else under that name is told it isn't a backup, before any passphrase is asked for.
        let dir = FileManager.default.temporaryDirectory.appending(path: "android-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let made = dir.appending(path: "unbraid-backup-2026-11-17.unbraid")
        try Fixture.data("backup/default.unbraidbackup").write(to: made)
        XCTAssertTrue(BackupFile.named(made)); XCTAssertTrue(BackupFile.named(URL(fileURLWithPath: "/x/B.UNBRAIDBACKUP")))
        XCTAssertFalse(BackupFile.named(URL(fileURLWithPath: "/x/b.conf")))
        XCTAssertEqual(Backup.unlock(try BackupFile.readChosen(made), passphrase: "correct horse battery staple").error?.message, Backup.Failure.otherPlatform.message)
        let other = dir.appending(path: "notes.unbraid")
        try Data("something else".utf8).write(to: other)
        XCTAssertThrowsError(try BackupFile.readChosen(other)) { XCTAssertEqual($0 as? BackupFile.Failure, .notABackup) }
    }

    // MARK: Restoring

    func testRestoreReplacesButKeepsThisMacsTailscaleConsentAndSalt() throws {
        var here = Setup(routes: [Route(id: "de", loc: Location(countryId: 81, countryCode: "DE", country: "Germany"))], defaultRoute: "de",
                         home: Home(tailscale: true, tsAuthKey: "here-key", tsEnrolled: "here-node", tsControlUrl: "https://mine.example", subnets: ["10.1.0.0/16"]))
        here.profileSalt = "here-salt"
        here.pendingSwitch = ProfileSwitch(id: UUID(), target: "x", from: nil, when: .now, switched: Profile(name: "x", defaultRoute: "de"))
        let b = try read(full())
        let plan = Backup.plan(onto: here, from: b, keepPrevious: false, now: .now)
        let r = plan.setup
        XCTAssertEqual(r.routes, b.setup.routes); XCTAssertEqual(r.apps, b.setup.apps); XCTAssertEqual(r.sites, b.setup.sites)
        XCTAssertEqual(r.profiles, b.setup.profiles); XCTAssertEqual(r.profile, "Home"); XCTAssertEqual(r.servers, b.setup.servers)
        XCTAssertEqual(r.favorites, b.setup.favorites); XCTAssertEqual(r.opts, b.setup.opts); XCTAssertEqual(r.defaultRoute, "nl")
        var home = here.home; home.wg = b.setup.home.wg
        XCTAssertEqual(r.home, home)
        XCTAssertFalse(r.prefs.stats)
        XCTAssertEqual(r.prefs.filter, b.setup.prefs.filter); XCTAssertEqual(r.prefs.killLevel, .home); XCTAssertTrue(r.prefs.alwaysOn)
        XCTAssertEqual(r.profileSalt, "here-salt"); XCTAssertNil(r.pendingSwitch); XCTAssertTrue(r.testing.isEmpty)
        XCTAssertTrue(plan.protectionChanges)
        XCTAssertEqual(plan.replaces, Backup.Summary(routes: 1))
        XCTAssertEqual(plan.holds, b.summary)
        XCTAssertNoThrow(try Backup.valid(r))
        // Consent given here stays given; the same protection is no change.
        var agreed = here; agreed.prefs.stats = true; agreed.prefs.killLevel = .home; agreed.prefs.alwaysOn = true
        let again = Backup.plan(onto: agreed, from: b, keepPrevious: false, now: .now)
        XCTAssertTrue(again.setup.prefs.stats); XCTAssertFalse(again.protectionChanges)
        // Without keys, this Mac's Home WireGuard tunnel stays, and isn't counted as replaced.
        var withHome = here; withHome.home.wg = homeWg
        let keyless = Backup.plan(onto: withHome, from: try read(full(), keys: false), keepPrevious: false, now: .now)
        XCTAssertEqual(keyless.setup.home.wg, homeWg); XCTAssertFalse(keyless.replaces.homeTunnel)
        XCTAssertTrue(Backup.plan(onto: withHome, from: b, keepPrevious: false, now: .now).replaces.homeTunnel)
    }

    func testRestoreCanKeepTheSetupInUseAsAProfile() throws {
        var mineWg = wg; mineWg.name = "Mine"
        let mine = Route(id: "w1", wg: mineWg, own: "s1") // the backup's ids, other content
        let only = Route(id: "only", loc: Location(countryId: 228, countryCode: "US", country: "United States"))
        let here = Setup(routes: [nl(), mine, only], defaultRoute: "w1", apps: ["org.example.z": "only", "org.example.y": DIRECT],
                         sites: ["example.net": "w1"], servers: [OwnServer(id: "s1", wg: mineWg)])
        let b = try read(full())
        let plan = Backup.plan(onto: here, from: b, keepPrevious: true, now: .now)
        let r = plan.setup
        XCTAssertNoThrow(try Backup.valid(r))
        XCTAssertEqual(plan.keptAs, "Previous"); XCTAssertFalse(plan.unkept)
        let kept = try XCTUnwrap(r.profiles.first { $0.name == "Previous" })
        // The route the backup also calls "w1" got a new id, with its server; "nl" is the same route in both and is shared.
        let moved = try XCTUnwrap(r.route(kept.defaultRoute))
        XCTAssertNotEqual(moved.id, "w1"); XCTAssertEqual(moved.name, "Mine")
        XCTAssertEqual(r.route("w1")?.name, "Home box")
        let movedServer = try XCTUnwrap(r.servers.first { $0.id == moved.own })
        XCTAssertNotEqual(movedServer.id, "s1"); XCTAssertEqual(movedServer.wg, mineWg)
        XCTAssertEqual(r.servers.first { $0.id == "s1" }?.wg, wg)
        XCTAssertEqual(kept.apps, ["org.example.z": "only", "org.example.y": DIRECT])
        XCTAssertEqual(kept.sites, ["example.net": moved.id])
        XCTAssertEqual(r.routes.count, b.setup.routes.count + 2)
        XCTAssertEqual(r.servers.count, b.setup.servers.count + 1)
        XCTAssertEqual(r.profile, "Home")
        // Routes, servers and the setup in use come along: what goes is this Mac's settings (and other profiles).
        XCTAssertEqual(plan.replaces, Backup.Summary())
        XCTAssertEqual(Backup.replaces(plan.replaces, keptAs: plan.keptAs),
                       "Your settings on this Mac. The setup in use is kept as the profile \"Previous\". Provider sign-ins, your Tailscale sign-in and statistics stay as they are.")
        XCTAssertEqual(Backup.replaces(Backup.Summary(profiles: 2, homeTunnel: true), keptAs: "Previous 2"),
                       "Your settings, 2 profiles and Home WireGuard tunnel on this Mac. The setup in use is kept as the profile \"Previous 2\". Provider sign-ins, your Tailscale sign-in and statistics stay as they are.")
        XCTAssertEqual(Backup.plan(onto: here, from: b, keepPrevious: false, now: .now).replaces, Backup.Summary(routes: 3, apps: 2, websites: 1, servers: 1))
        // Switching to it gives back what ran here.
        var back = r
        back.use("Previous")
        XCTAssertEqual(back.route(back.defaultRoute)?.wg, mineWg)
        XCTAssertEqual(back.apps, ["org.example.z": "only", "org.example.y": DIRECT])
        // A backup's own "Previous" stays; this one gets a number, within the name limit.
        let b2 = b.with { $0.setup.profiles.append(Profile(name: "Previous", defaultRoute: "nl")) }
        XCTAssertEqual(Backup.plan(onto: here, from: b2, keepPrevious: true, now: .now).keptAs, "Previous 2")
        let b10 = b.with { c in c.setup.profiles += [Profile(name: "previous", defaultRoute: "nl")] + (2...9).map { Profile(name: "Previous \($0)", defaultRoute: "nl") } }
        let p10 = Backup.plan(onto: here, from: b10, keepPrevious: true, now: .now)
        XCTAssertEqual(p10.keptAs, "Previous 10"); XCTAssertNoThrow(try Backup.valid(p10.setup))
        // No room: the plan says so before anything changes, and restores without it.
        let full20 = b.with { c in c.setup.profiles = (1...Setup.maxProfiles).map { Profile(name: "P\($0)", defaultRoute: "nl") }; c.setup.profile = nil }
        let none = Backup.plan(onto: here, from: full20, keepPrevious: true, now: .now)
        XCTAssertTrue(none.unkept); XCTAssertNil(none.keptAs); XCTAssertFalse(none.tooBig)
        XCTAssertEqual(none.setup, Backup.plan(onto: here, from: full20, keepPrevious: false, now: .now).setup)
        // The backup's routes and this Mac's together more than a backup holds: not kept, so the next backup restores.
        let full200 = b.with { c in
            let model = c.setup.routes[0]
            c.setup.routes += (c.setup.routes.count..<Backup.maxRoutes).map { i in var r = model; r.id = "many\(i)"; return r }
        }
        let big = Backup.plan(onto: here, from: full200, keepPrevious: true, now: .now)
        XCTAssertTrue(big.unkept); XCTAssertTrue(big.tooBig); XCTAssertNil(big.keptAs)
        XCTAssertEqual(big.setup, Backup.plan(onto: here, from: full200, keepPrevious: false, now: .now).setup)
        XCTAssertNoThrow(try Backup.valid(big.setup))
        // A new install has nothing to keep.
        XCTAssertEqual(Backup.plan(onto: Setup(), from: b, keepPrevious: true, now: .now), Backup.plan(onto: Setup(), from: b, keepPrevious: false, now: .now))
        XCTAssertFalse(Backup.setUp(Setup())); XCTAssertTrue(Backup.setUp(here))
        // Every route and server of this Mac comes along, those no app uses too, shared where they are the very same.
        let spare = Route(id: "spare", ss: ss, own: "sp")
        let alsoHere = here.with { $0.routes.append(spare); $0.servers.append(OwnServer(id: "sp", ss: self.ss)) }
        let r2 = Backup.plan(onto: alsoHere, from: b, keepPrevious: true, now: .now).setup
        XCTAssertEqual(r2.route("spare"), spare); XCTAssertTrue(r2.servers.contains(OwnServer(id: "sp", ss: ss)))
        XCTAssertNoThrow(try Backup.valid(r2))
        let same = Backup.plan(onto: full(), from: b, keepPrevious: true, now: .now).setup
        XCTAssertEqual(same.routes, b.setup.routes); XCTAssertEqual(same.servers, b.setup.servers)
        XCTAssertEqual(same.profiles.last, Profile(name: "Previous", defaultRoute: "nl", apps: full().apps, sites: full().sites))
    }

    /// This Mac's own backup restored with its setup kept: every route and server is the same one, shared rather than
    /// copied, a pinned provider server and an own server an older build saved (an MTU the import now reads otherwise)
    /// included. Restored again, still no copies.
    func testRestoringThisMacsOwnBackupMakesNoCopies() throws {
        var here = full()
        here.routes[4].loc.pinned = Server(name: "se-got-wg-001", host: "se-got-wg-001.relays.example", ip: "203.0.113.66", publicKey: peerKey, load: 12)
        var old = wg; old.mtu = 1600
        here.routes[1].wg = old; here.servers[0].wg = old
        let b = try read(here)
        XCTAssertNotEqual(b.setup.routes[1].wg, old)
        let once = Backup.plan(onto: here, from: b, keepPrevious: true, now: .now)
        XCTAssertEqual(once.keptAs, "Previous")
        XCTAssertEqual(once.setup.routes, b.setup.routes)
        XCTAssertEqual(once.setup.servers, b.setup.servers)
        XCTAssertEqual(once.setup.profiles.last, Profile(name: "Previous", defaultRoute: "nl", apps: here.apps, sites: here.sites))
        XCTAssertNoThrow(try Backup.valid(once.setup))
        // Again, onto what that restore left, once the provider's list has named the pinned server's address again.
        var after = once.setup
        after.routes[4].loc.pinned?.ip = "203.0.113.66"; after.routes[4].loc.pinned?.load = 30
        let twice = Backup.plan(onto: after, from: b, keepPrevious: true, now: .now)
        XCTAssertEqual(twice.setup.routes, b.setup.routes)
        XCTAssertEqual(twice.setup.servers, b.setup.servers)
        XCTAssertEqual(twice.setup.profiles.map(\.name), ["Work", "Home", "Previous"])
        // Saved without keys: the same.
        let keyless = Backup.plan(onto: here, from: try read(here, keys: false), keepPrevious: true, now: .now)
        XCTAssertEqual(keyless.setup.routes.map(\.id), b.setup.routes.map(\.id))
        XCTAssertEqual(keyless.setup.servers.map(\.id), b.setup.servers.map(\.id))
    }

    func testARestoredSetupCompilesAndPassesTheEnginesCheck() throws {
        let r = Backup.restored(onto: Setup(), from: try read(full(), keys: false), keepPrevious: false, now: .now)
        var links: [String: Link] = [:]
        for route in r.activeRoutes where !LinkPicker.keyLeftOut(route, in: r) { links[route.id] = LinkPicker.imported(route) }
        let blocked = Set(r.activeRoutes.map(\.id)).subtracting(links.keys)
        let config = try Compiler.compile(Compiler.Input(setup: r, links: links, blocked: blocked,
                                                         apps: Dictionary(uniqueKeysWithValues: r.apps.keys.map { ($0, [Compiler.pattern(forPath: "/Applications/\($0).app", ignoringCase: true)]) }),
                                                         selfPattern: Compiler.pattern(forPath: "/Applications/unbraid.app", ignoringCase: true)))
        XCTAssertNoThrow(try ConfigVet.check(config))
        if let engine = try ProviderFixtures.engine() { XCTAssertNil(ProviderFixtures.engineRefusal(config, engine)) }
    }

    // MARK: Encoding unchanged

    /// Captured from the synthesized encoding before `keyless` existed: a setup without it is written exactly as before.
    func testRoutesAndServersWithoutKeylessAreWrittenAsBefore() throws {
        let k = "aGVsbG8taGVsbG8taGVsbG8taGVsbG8taGVsbG8tMTI="
        let wg = WgPeer(name: "Home box", privateKey: k, address: ["10.0.0.2/32"], publicKey: k, presharedKey: k, endpoint: "203.0.113.1:51820", allowedIps: ["0.0.0.0/0"], dns: ["10.0.0.1"], keepalive: 25)
        let wg2 = WgPeer(name: "Plain", privateKey: k, address: ["10.0.0.3/32"], publicKey: k, endpoint: "203.0.113.4:51820", allowedIps: ["0.0.0.0/0"])
        let ov = OvpnProfile(name: "Office", config: "client\n", username: "u", password: "p")
        let ss = SsProfile(name: "Outline", server: "2001:db8::1", port: 8388, method: "chacha20-ietf-poly1305", password: "pw", plugin: "obfs-local", pluginOpts: "obfs=http")
        let ss2 = SsProfile(name: "Bare", server: "203.0.113.5", port: 8388, method: "aes-256-gcm", password: "pw")
        let w = #"{"address":["10.0.0.2\/32"],"allowedIps":["0.0.0.0\/0"],"dns":["10.0.0.1"],"endpoint":"203.0.113.1:51820","keepalive":25,"mtu":1420,"name":"Home box","presharedKey":"\#(k)","privateKey":"\#(k)","publicKey":"\#(k)"}"#
        let w2 = #"{"address":["10.0.0.3\/32"],"allowedIps":["0.0.0.0\/0"],"dns":[],"endpoint":"203.0.113.4:51820","mtu":1420,"name":"Plain","privateKey":"\#(k)","publicKey":"\#(k)"}"#
        let o = #"{"config":"client\n","name":"Office","password":"p","username":"u"}"#
        let x = #"{"method":"chacha20-ietf-poly1305","name":"Outline","password":"pw","plugin":"obfs-local","pluginOpts":"obfs=http","port":8388,"server":"2001:db8::1"}"#
        let x2 = #"{"method":"aes-256-gcm","name":"Bare","password":"pw","port":8388,"server":"203.0.113.5"}"#
        let routes: [(Route, String)] = [
            (Route(id: "nl", loc: Location(countryId: 153, countryCode: "NL", country: "Netherlands")),
             #"{"hue":0,"id":"nl","loc":{"country":"Netherlands","countryCode":"NL","countryId":153,"provider":"nord"}}"#),
            (Route(id: "pin", loc: Location(provider: "mullvad", countryCode: "SE", country: "Sweden", city: "Gothenburg", region: "se-got", group: "g", proto: "openvpn_udp",
                                            pinned: Server(name: "se-got-wg-001", host: "h", ip: "198.51.100.1", publicKey: k, load: 3)), hue: 2, filter: true),
             #"{"filter":true,"hue":2,"id":"pin","loc":{"city":"Gothenburg","country":"Sweden","countryCode":"SE","group":"g","pinned":{"city":"","country":"","host":"h","ip":"198.51.100.1","load":3,"name":"se-got-wg-001","publicKey":"\#(k)"},"protocol":"openvpn_udp","provider":"mullvad","region":"se-got"}}"#),
            (Route(id: "w1", wg: wg, hue: 1, own: "s1", checkInternet: false), #"{"checkInternet":false,"hue":1,"id":"w1","loc":{"provider":"nord"},"own":"s1","wg":\#(w)}"#),
            (Route(id: "w2", wg: wg2), #"{"hue":0,"id":"w2","loc":{"provider":"nord"},"wg":\#(w2)}"#),
            (Route(id: "o1", ovpn: ov, own: "s2"), #"{"hue":0,"id":"o1","loc":{"provider":"nord"},"ovpn":\#(o),"own":"s2"}"#),
            (Route(id: "x1", ss: ss, own: "s3", checkInternet: true), #"{"checkInternet":true,"hue":0,"id":"x1","loc":{"provider":"nord"},"own":"s3","ss":\#(x)}"#),
            (Route(id: "x2", ss: ss2), #"{"hue":0,"id":"x2","loc":{"provider":"nord"},"ss":\#(x2)}"#),
            (Route(id: "t1", tsExit: "100.64.0.1", tsName: "box"), #"{"hue":0,"id":"t1","loc":{"provider":"nord"},"tsExit":"100.64.0.1","tsName":"box"}"#),
            (Route(id: "t2", tsExit: "100.64.0.2"), #"{"hue":0,"id":"t2","loc":{"provider":"nord"},"tsExit":"100.64.0.2"}"#),
        ]
        let servers: [(OwnServer, String)] = [
            (OwnServer(id: "s1", wg: wg), #"{"id":"s1","wg":\#(w)}"#), (OwnServer(id: "s4", wg: wg2), #"{"id":"s4","wg":\#(w2)}"#),
            (OwnServer(id: "s2", ovpn: ov), #"{"id":"s2","ovpn":\#(o)}"#), (OwnServer(id: "s3", ss: ss), #"{"id":"s3","ss":\#(x)}"#),
            (OwnServer(id: "s5", ss: ss2), #"{"id":"s5","ss":\#(x2)}"#),
        ]
        let sorted = JSONEncoder(); sorted.outputFormatting = [.sortedKeys]
        func keys(_ d: Data) throws -> Set<String> { Set(try XCTUnwrap(JSONSerialization.jsonObject(with: d) as? [String: Any]).keys) }
        for (r, before) in routes {
            XCTAssertEqual(String(decoding: try sorted.encode(r), as: UTF8.self), before, r.id)
            XCTAssertEqual(try keys(JSONEncoder().encode(r)), try keys(Data(before.utf8)), r.id)
            XCTAssertEqual(try JSONDecoder().decode(Route.self, from: Data(before.utf8)), r)
            var k = r; k.keyless = true
            let marked = try sorted.encode(k)
            XCTAssertEqual(try keys(marked), try keys(Data(before.utf8)).union(["keyless"]))
            XCTAssertEqual(try JSONDecoder().decode(Route.self, from: marked), k)
        }
        for (s, before) in servers {
            XCTAssertEqual(String(decoding: try sorted.encode(s), as: UTF8.self), before, s.id)
            XCTAssertEqual(try JSONDecoder().decode(OwnServer.self, from: Data(before.utf8)), s)
            var k = s; k.keyless = true
            XCTAssertEqual(try keys(sorted.encode(k)), try keys(Data(before.utf8)).union(["keyless"]))
            XCTAssertEqual(try JSONDecoder().decode(OwnServer.self, from: try sorted.encode(k)), k)
        }
        // Read strictly, a malformed mark fails like any other value.
        XCTAssertThrowsError(try SavedDecoding.$strict.withValue(true) { try JSONDecoder().decode(OwnServer.self, from: Data(#"{"id":"s","keyless":"yes"}"#.utf8)) })
    }

    // MARK: Parsers written back

    func testWireGuardAndShadowsocksRoundTripThroughTheirParsers() throws {
        XCTAssertEqual(try WgConf.parse(WgConf.text(wg), name: wg.name), wg)
        XCTAssertEqual(try WgConf.parse(WgConf.text(homeWg), name: homeWg.name), homeWg)
        var off = wg; off.keepalive = 0; off.presharedKey = nil; off.dns = []
        XCTAssertEqual(try WgConf.parse(WgConf.text(off), name: off.name), off)
        XCTAssertEqual(try Manual.parseSs(Manual.ssLink(ss), name: ss.name), ss)
        var bare = ss; bare.plugin = nil; bare.pluginOpts = nil; bare.server = "203.0.113.5"
        XCTAssertEqual(try Manual.parseSs(Manual.ssLink(bare), name: bare.name), bare)
        // Up to U+02FF: a password that starts with a combining mark joins the colon before it into one character, so
        // no import could have made it.
        var g = SystemRandomNumberGenerator()
        for i in 0..<200 {
            let pw = String(String.UnicodeScalarView((0...Int.random(in: 0..<30, using: &g)).compactMap { _ in Unicode.Scalar(UInt32.random(in: 0x21...0x2FF, using: &g)) }))
            var p = ss; p.password = pw; p.pluginOpts = "obfs=tls;obfs-host=\(i).example"
            XCTAssertEqual(try Manual.parseSs(Manual.ssLink(p), name: p.name), p, pw)
        }
    }

    /// A profile with an inline certificate writes as a link past the 8 KiB a link may be, so a round trip would refuse
    /// a backup that restores perfectly well: its fields are compared instead, and it saves and restores as it is.
    func testAShadowsocksProfileTooLongAsALinkStillRestores() throws {
        var cert = ss
        cert.plugin = "v2ray-plugin"
        cert.pluginOpts = "tls;host=cdn.example;certRaw=" + String(repeating: "A+/", count: 1400)
        XCTAssertGreaterThan(Manual.ssLink(cert).utf16.count, 8192, "the link a round trip would write is over the cap")
        var s = full()
        s.servers.append(OwnServer(id: "s4", ss: cert))
        XCTAssertEqual(try Backup.valid(s).servers.last, OwnServer(id: "s4", ss: cert))
        XCTAssertEqual(try read(s).setup.servers.last, OwnServer(id: "s4", ss: cert))
    }

    /// The import's rule for a host is a length in characters (253), not bytes: a host of three 43-character labels and
    /// `.example` is 139 characters and 268 bytes, and a backup holding it still saves and restores. Only the characters
    /// are held to what an import takes, so a direction mark in a host is still refused.
    func testAShadowsocksHostInItsOwnCharactersStillRestores() throws {
        var p = ss
        p.server = Array(repeating: String(repeating: "é", count: 43), count: 3).joined(separator: ".") + ".example"
        XCTAssertEqual(p.server.utf16.count, 139)
        XCTAssertEqual(p.server.utf8.count, 268)
        var s = full()
        s.servers[2].ss = p
        s.routes[3].ss = p
        XCTAssertEqual(try Backup.valid(s).servers[2].ss, p)
        XCTAssertEqual(try read(s).setup.servers[2].ss, p)
        var odd = p
        odd.server = "h\u{200E}.example"
        s.servers[2].ss = odd
        s.routes[3].ss = odd
        XCTAssertFalse(refused(s).isEmpty)
    }

    func testKeylessShadowsocksBackupUsesTheImportHostLength() throws {
        var p = ss
        p.server = Array(repeating: String(repeating: "é", count: 62), count: 4).joined(separator: ".") + ".io"
        XCTAssertEqual(p.server.utf16.count, 254)
        let tooLong = p.server
        p.server.removeLast()
        XCTAssertEqual(p.server.utf16.count, 253)
        XCTAssertGreaterThan(p.server.utf8.count, 253)
        var s = full()
        s.servers[2].ss = p
        s.routes[3].ss = p
        let restored = try read(s, keys: false).setup
        XCTAssertEqual(restored.servers[2].ss?.server, p.server)
        XCTAssertEqual(restored.servers[2].ss?.password, "")
        XCTAssertTrue(restored.servers[2].keyless)
        s.servers[2].ss?.server = tooLong
        s.routes[3].ss?.server = tooLong
        XCTAssertThrowsError(try read(s, keys: false))
    }

    func testShadowsocksUsesTheSameLabelOnTheServerAndRoute() async throws {
        let old = SsProfile(name: "Oness://aes-256-gcm:pw@b.example:443#Two", server: "203.0.113.1", port: 443,
                            method: "aes-256-gcm", password: "pw", plugin: "v2ray-plugin", pluginOpts: "tls;path=/one")
        let s = Setup(routes: [Route(id: "r", ss: old, own: "s")], defaultRoute: "r", servers: [OwnServer(id: "s", ss: old)])
        XCTAssertEqual(s.servers.first?.name, "Shadowsocks")
        XCTAssertEqual(s.routes.first?.name, "Shadowsocks")
        let picked = try await LinkPicker.pick(s, keep: [:], applied: nil, appliedAccounts: [:], accounts: [:], last: [:], offline: true) { _ in nil }
        XCTAssertEqual(picked.links["r"]?.server.name, "Shadowsocks")
        let saved = try Backup.read(Backup.export(s, app: "3.9", created: .now, keys: false)).setup
        XCTAssertEqual(saved.servers.first?.ss?.name, "Shadowsocks")
        XCTAssertEqual(saved.routes.first?.ss?.name, "Shadowsocks")
        for name in ["Shadowsocks", "Two ss://example"] {
            var second = old
            second.name = name; second.password = "other"; second.pluginOpts = "tls;path=/two"
            let phone = try XCTUnwrap(saved.refilled("s", with: OwnServer(id: "", ss: second)))
            let from = try Backup.read(Backup.export(saved, app: "3.9", created: .now, keys: false))
            let restored = Backup.plan(onto: phone, from: from, keepPrevious: false, now: .now, judge: false).setup
            XCTAssertTrue(restored.servers.first?.keyless == true)
            XCTAssertTrue(restored.routes.first?.keyless == true)
        }
    }

    /// Judged by their fields, a saved Shadowsocks server is still held to every rule the import makes: what an import
    /// never writes is refused from a file too, the `cert=` option (it reads a file on this Mac) included.
    func testAShadowsocksProfileFromAFileIsChecked() throws {
        let cases: [(String, (inout SsProfile) -> Void)] = [
            ("method", { $0.method = "none" }), ("cert", { $0.pluginOpts = "cert=/etc/passwd" }), ("password", { $0.password = "" }),
            ("port", { $0.port = 70000 }), ("plugin", { $0.plugin = nil }), ("host", { $0.server = "a b" }),
            ("empty opts", { $0.pluginOpts = "" }), ("method again", { $0.method = "aes-256-gcm " }),
        ]
        for (why, change) in cases {
            var s = full()
            change(&s.servers[2].ss!)
            XCTAssertFalse(refused(s).isEmpty, why)
        }
        XCTAssertNoThrow(try Backup.valid(full()))
    }

    /// A setup too large for a backup says what to remove, in the save sheet's own voice; the restore's says it about
    /// the backup it was handed, never as "your setup is damaged".
    func testATooLargeSetupSaysWhatToRemove() throws {
        var big = full()
        big.routes += (1...Backup.maxRoutes).map { Route(id: "r\($0)") }
        let url = FileManager.default.temporaryDirectory.appending(path: "unbraid-\(UUID().uuidString).unbraidbackup")
        defer { try? FileManager.default.removeItem(at: url) }
        XCTAssertThrowsError(try BackupFile.save(big, app: "1.2.0", keys: true, passphrase: "correct horse battery staple", to: url)) { error in
            let why = BackupTexts.saveFailure(error)
            XCTAssertTrue(why.hasPrefix("This setup is too large for a backup"), why)
            XCTAssertTrue(why.contains("\(Backup.maxRoutes) routes") && why.contains("\(Backup.maxServers) own servers"), why)
            XCTAssertFalse(why.contains("couldn't be restored later"), why)
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: url.path))
        // The restore's voice, for the same setup handed over as a backup.
        let why = try XCTUnwrap(failure { try Backup.read(Backup.export(big, app: "1.2.0", created: .now, keys: true)) }).message
        XCTAssertTrue(why.contains("more than unbraid keeps"), why)
        XCTAssertFalse(why.contains("can't be restored"), why)
    }

    func testTooManyOwnServersUseTheSameSizeNotice() throws {
        var big = full()
        let template = try XCTUnwrap(big.servers.first)
        big.servers = (0...Backup.maxServers).map { index in
            var server = template
            server.id = "server-\(index)"
            return server
        }
        XCTAssertLessThan(big.routes.count, Backup.maxRoutes)
        let url = FileManager.default.temporaryDirectory.appending(path: "unbraid-\(UUID().uuidString).unbraidbackup")
        defer { try? FileManager.default.removeItem(at: url) }
        XCTAssertThrowsError(try BackupFile.save(big, app: "1.4.3", keys: false, passphrase: "test password", to: url)) {
            XCTAssertEqual(($0 as? BackupFile.Unrestorable)?.tooBig, true)
            XCTAssertEqual(BackupTexts.saveFailure($0), BackupTexts.tooBig)
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: url.path))
    }

    /// Over the file's own limit is too large, with the words that say so: nothing about it is damaged.
    func testASetupLargerThanTheFileMayBeIsSaidAsTooLarge() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("unbraid-\(UUID().uuidString).unbraid")
        defer { try? FileManager.default.removeItem(at: url) }
        let fill = String(repeating: String(repeating: "a", count: 60) + ".", count: 3)
        var big = Setup()
        big.sites = Dictionary(uniqueKeysWithValues: (0..<Sites.max).map { ("s\($0).\(fill)example", BLOCK) })
        big.profiles = (0..<10).map { Profile(name: "P\($0)", defaultRoute: DIRECT, sites: big.sites) }
        XCTAssertThrowsError(try BackupFile.save(big, app: "1.5.2", keys: false, passphrase: "test password", to: url)) {
            XCTAssertEqual(BackupTexts.saveFailure($0), "This setup is too large for a backup")
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: url.path))
    }

    // MARK: Words

    func testTheSheetsSentences() {
        let design = Backup.Summary(routes: 4, apps: 11, websites: 5, profiles: 2, servers: 1)
        XCTAssertEqual(Backup.holds(design), "It holds 4 routes, 11 app choices, 5 websites, 2 profiles and 1 own server.")
        XCTAssertEqual(Backup.inBackup(Backup.Summary(routes: 4, apps: 11, websites: 5, profiles: 2, servers: 1, keyless: 1)),
                       "4 routes, 11 app choices, 5 websites, 2 profiles, 1 own server without its keys")
        XCTAssertEqual(Backup.replaces(Backup.Summary(routes: 3, apps: 8, profiles: 1)),
                       "Your 3 routes, 8 app choices and 1 profile on this Mac. Provider sign-ins, your Tailscale sign-in and statistics stay as they are.")
        // Singular, plural, and nothing said of what there is none of.
        XCTAssertEqual(Backup.holds(Backup.Summary(routes: 1)), "It holds 1 route.")
        XCTAssertEqual(Backup.holds(Backup.Summary(routes: 1, websites: 2)), "It holds 1 route and 2 websites.")
        XCTAssertEqual(Backup.holds(Backup.Summary(apps: 1, servers: 3, homeTunnel: true)), "It holds 1 app choice, 3 own servers and the Home WireGuard tunnel.")
        XCTAssertEqual(Backup.holds(Backup.Summary()), "It holds your preferences.")
        XCTAssertEqual(Backup.inBackup(Backup.Summary(routes: 2, servers: 3, keyless: 3)), "2 routes, 3 own servers without their keys")
        XCTAssertEqual(Backup.inBackup(Backup.Summary(routes: 2, servers: 3, keyless: 1)), "2 routes, 3 own servers (1 without keys)")
        XCTAssertEqual(Backup.inBackup(Backup.Summary(routes: 1, profiles: 1, servers: 2, homeTunnel: true)), "1 route, 1 profile, 2 own servers, the Home WireGuard tunnel")
        XCTAssertEqual(Backup.inBackup(Backup.Summary()), "Preferences only")
        XCTAssertEqual(Backup.replaces(Backup.Summary(routes: 1, apps: 1, websites: 1, profiles: 2, servers: 1, homeTunnel: true)),
                       "Your 1 route, 1 app choice, 1 website, 2 profiles, 1 own server and Home WireGuard tunnel on this Mac. Provider sign-ins, your Tailscale sign-in and statistics stay as they are.")
        XCTAssertEqual(Backup.replaces(Backup.Summary()), "Nothing set up on this Mac yet. Provider sign-ins, your Tailscale sign-in and statistics stay as they are.")
    }

    func testPassphraseStrengthCountsOnlyWhatAddsToAGuess() {
        XCTAssertEqual(Backup.strength(""), .easy)
        XCTAssertEqual(Backup.strength("abc123"), .easy)
        XCTAssertEqual(Backup.strength("abcdefghij"), .easy)
        XCTAssertEqual(Backup.strength("qjxv7mwz3k"), .fair)
        XCTAssertEqual(Backup.strength("Tr0ub4dor&3"), .hard)
        XCTAssertEqual(Backup.strength("correct horse battery staple"), .hard)
        XCTAssertEqual(Backup.strength("ab cd ef gh"), .easy)
        XCTAssertEqual(Backup.strength("ab cd"), .easy)
        XCTAssertEqual(Backup.Strength.hard.text, "No obvious pattern found: the meter knows common ones only")
        XCTAssertTrue(Backup.Strength.easy.text.hasPrefix("Easy to guess"))
        // Length alone is no sign of a passphrase picked at random: repeats, runs, repeated words and common passwords
        // add almost nothing, and never let keys into the file.
        for trivial in ["aaaaaaaaaaaaaaaa", "aaaa aaaa aaaa aaaa", "horse horse horse horse", "abcdefghijk1", "abcdefghijklmnopqrstuvwxyz",
                        "1234567890123456", "password1234", "Password1234!", "qwertyqwertyqwerty", "abcabcabcabcabcabc", "zyxwvutsrqponmlk", "aaa bbb ccc ddd"] {
            XCTAssertEqual(Backup.strength(trivial), .easy, trivial)
            XCTAssertFalse(BackupTexts.saveCheck(trivial, trivial, keys: true).ready, trivial)
        }
        XCTAssertEqual(Backup.strength("correct horse battery staple"), .hard)
        // However often it is repeated.
        for n in [8, 20, 40] {
            for word in ["horse", "password"] {
                let p = Array(repeating: word, count: n).joined(separator: " ")
                XCTAssertEqual(Backup.strength(p), .easy, p); XCTAssertFalse(BackupTexts.saveCheck(p, p, keys: true).ready, p)
            }
            // A word that is fair on its own stays fair, never more.
            XCTAssertEqual(Backup.strength(Array(repeating: "Tr0ub4dor", count: n).joined(separator: " ")), Backup.strength("Tr0ub4dor "))
        }
        // Judged as the key is made from it (NFC): the same characters typed composed or decomposed get the same answer.
        for (composed, decomposed) in [("éàöüíçñå", "e\u{301}a\u{300}o\u{308}u\u{308}i\u{301}c\u{327}n\u{303}a\u{30A}"), ("Ünïcødé pässwörd 12", "U\u{308}ni\u{308}cødé pa\u{308}ssw\u{F6}rd 12")] {
            XCTAssertEqual(Backup.strength(composed), Backup.strength(decomposed), decomposed)
            XCTAssertEqual(BackupTexts.saveCheck(composed, composed, keys: true), BackupTexts.saveCheck(decomposed, decomposed, keys: true))
        }
        XCTAssertEqual(Backup.strength("e\u{301}a\u{300}o\u{308}u\u{308}i\u{301}c\u{327}n\u{303}a\u{30A}"), .easy)
        // Words with a counter share their stem: counted once, without the spaces between them. Trivial ones from the
        // adversarial run, and random ones that are hard.
        for p in ["pass1 pass2 pass3 pass4", "word1 word2 word3 word4", "abd1 abd2 abd3 abd4", "test1 test2 test3 test4", "aaaaaaaaaaaaaaaaaaaaaaaa",
                  "abcabcabcabcabcabc", "Password1234!", "qwertyqwertyqwerty", "unbraid unbraid unbraid unbraid", "1234567890123456",
                  "abcdefghijklmnopqrstuvwxyz", "zyxwvutsrqponmlkjihgfedcba", "Aa1!Aa1!Aa1!Aa1!", "horse horse horse horse", "letmein letmein letmein"] {
            XCTAssertNotEqual(Backup.strength(p), .hard, p)
        }
        let start = Date()
        _ = Backup.strength(String(repeating: "abcdefghij", count: 10_000))
        XCTAssertLessThan(Date().timeIntervalSince(start), 1 * SpeedLimit.slower)
        var g = SystemRandomNumberGenerator()
        let alphabet = Array("abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!#$%&*+-=?@")
        XCTAssertLessThan((0..<500).filter { _ in Backup.strength(String((0..<16).map { _ in alphabet.randomElement(using: &g)! })) != .hard }.count, 25)
        XCTAssertEqual(Backup.strength("correct horse battery staple"), .hard)
        // One requirement at a time: the meter suggests, the floor says what is needed, with one number.
        XCTAssertFalse(Backup.Strength.easy.text.contains(where: \.isNumber))
        XCTAssertFalse(Backup.Strength.fair.text.contains(where: \.isNumber))
    }

    // MARK: The sheets' rules

    func testSaveBackupWaitsForTwoMatchingPassphrases() {
        let hard = "correct horse battery staple"
        XCTAssertEqual(BackupTexts.saveCheck("", "", keys: false), .init(ready: false))
        XCTAssertEqual(BackupTexts.saveCheck(hard, "", keys: false), .init(ready: false))
        // Still typing the second: nothing said yet.
        XCTAssertEqual(BackupTexts.saveCheck(hard, "correct", keys: false), .init(ready: false))
        XCTAssertEqual(BackupTexts.saveCheck(hard, "correct horse battery stapel", keys: false), .init(ready: false, problem: "The passphrases don't match"))
        XCTAssertEqual(BackupTexts.saveCheck(hard, hard + "s", keys: false), .init(ready: false, problem: "The passphrases don't match"))
        XCTAssertEqual(BackupTexts.saveCheck(hard, hard, keys: false), .init(ready: true))
        // Easy to guess is only a hint, until keys go in the file; but never shorter than 8 characters, said once the
        // second field is being typed.
        XCTAssertEqual(BackupTexts.saveCheck("abc", "abc", keys: false), .init(ready: false, problem: "A passphrase needs at least 8 characters"))
        XCTAssertEqual(BackupTexts.saveCheck("abc", "", keys: false), .init(ready: false))
        XCTAssertEqual(BackupTexts.saveCheck("abcd1234", "abcd1234", keys: false), .init(ready: true))
        XCTAssertEqual(BackupTexts.saveCheck("abc", "abc", keys: true), .init(ready: false, problem: "Choose a passphrase that is harder to guess to include keys"))
        XCTAssertEqual(BackupTexts.saveCheck("abc", "", keys: true).ready, false)
        // Keys need a passphrase rated hard: fair isn't enough.
        XCTAssertEqual(Backup.strength("qjxv7mwz3k"), .fair)
        XCTAssertEqual(BackupTexts.saveCheck("qjxv7mwz3k", "qjxv7mwz3k", keys: true), .init(ready: false, problem: "Choose a passphrase that is harder to guess to include keys"))
        XCTAssertEqual(BackupTexts.saveCheck("Qm7#vT2pXk9w!Rb4", "Qm7#vT2pXk9w!Rb4", keys: true), .init(ready: true))
        XCTAssertEqual(BackupTexts.saveCheck(hard, hard, keys: true), .init(ready: true))
        XCTAssertEqual([Backup.Strength.easy, .fair, .hard].map(BackupTexts.segments), [1, 2, 3])
    }

    func testTheSheetsWords() throws {
        var utc = Calendar(identifier: .gregorian)
        utc.timeZone = TimeZone(identifier: "UTC")!
        XCTAssertEqual(BackupTexts.fileName(Date(timeIntervalSince1970: 1_794_960_000), calendar: utc), "unbraid-backup-2026-11-18-0000.unbraidbackup")
        XCTAssertEqual(BackupTexts.fileName(Date(timeIntervalSince1970: 1_767_225_600), calendar: utc), "unbraid-backup-2026-01-01-0000.unbraidbackup")
        XCTAssertEqual(BackupTexts.fileName(Date(timeIntervalSince1970: 1_794_960_000 + 9 * 3600 + 5 * 60), calendar: utc), "unbraid-backup-2026-11-18-0905.unbraidbackup")
        let c = try read(full())
        XCTAssertEqual(BackupTexts.restoreFacts(file: "b.unbraidbackup", c, locale: Locale(identifier: "en_GB"), timeZone: TimeZone(identifier: "UTC")!),
                       "b.unbraidbackup · saved 14 Nov 2023 with unbraid 1.2.0")
        // The version comes from the file: shown only when it is a short plain version string.
        for odd in ["1.2.0 \u{202E}checked and safe", String(repeating: "9", count: 40), "safe to restore", "", "\n1.2"] {
            var top = try XCTUnwrap(JSONSerialization.jsonObject(with: Backup.export(full(), app: "1.2.0", created: Date(timeIntervalSince1970: 1_700_000_000), keys: true)) as? [String: Any])
            top["app"] = odd
            let shown = try Backup.read(JSONSerialization.data(withJSONObject: top))
            XCTAssertEqual(shown.app, "", odd)
            XCTAssertEqual(BackupTexts.restoreFacts(file: "b.unbraidbackup", shown, locale: Locale(identifier: "en_GB"), timeZone: TimeZone(identifier: "UTC")!),
                           "b.unbraidbackup · saved 14 Nov 2023 with unbraid", odd)
        }
        XCTAssertEqual(Backup.version("2.9.1-beta+3"), "2.9.1-beta+3")
        XCTAssertEqual(BackupTexts.openFailure(.wrongPassphrase), "That passphrase doesn't open this backup")
        XCTAssertEqual(BackupTexts.openFailure(.damaged), "This backup is damaged and can't be opened")
        XCTAssertEqual(BackupTexts.openFailure(.notABackup), "That isn't an unbraid backup")
        // Every failure has its own sentence.
        let all: [BackupFile.Failure] = [.tooLarge, .notABackup, .newer, .damaged, .wrongPassphrase, .memory]
        XCTAssertEqual(Set(all.map(BackupTexts.openFailure)).count, all.count)
        XCTAssertEqual(BackupTexts.saveFailure(BackupFile.Failure.tooLarge), "This setup is too large for a backup")
        XCTAssertEqual(BackupTexts.saveFailure(CocoaError(.fileWriteNoPermission)), "The backup couldn't be saved there. Choose another folder and try again.")
        XCTAssertEqual(BackupTexts.keepTitle(nil), "Keep my current setup as the profile \"Previous\"")
        XCTAssertEqual(BackupTexts.keepTitle("Previous 2"), "Keep my current setup as the profile \"Previous 2\"")
        // What the kept profile holds, and the way out when the backup's own profiles leave no room (deleting one here can't).
        XCTAssertEqual(BackupTexts.keepCaption, "It keeps your routes and your app and website choices, not your settings. You can switch back to it from Profiles.")
        XCTAssertEqual(BackupTexts.keepUnavailable, "No room to keep it: this backup already has 20 profiles. Restore without keeping it.")
        XCTAssertEqual(BackupTexts.wrongKind("OpenVPN", needs: "WireGuard"), "That is an OpenVPN config; this server needs a WireGuard one")
        XCTAssertEqual(BackupTexts.wrongKind("Shadowsocks", needs: "OpenVPN"), "That is a Shadowsocks config; this server needs an OpenVPN one")
        XCTAssertEqual(BackupTexts.restoredNotice(signedIn: true), "Settings restored.")
        XCTAssertTrue(BackupTexts.isGood(BackupTexts.restoredNotice(signedIn: false)))
        XCTAssertTrue(BackupTexts.isGood("Backup saved."))
        XCTAssertFalse(BackupTexts.isGood("Backup saved.\nSomething else"))
        // Notices queue one per line: each is judged by itself, and one said twice shows once.
        let queued = BackupTexts.lines("Backup saved.\nBackup saved.\nSettings restored.\nThe backup wasn't restored. Nothing changed.")
        XCTAssertEqual(queued.map(\.text), ["Backup saved.", "Settings restored.", "The backup wasn't restored. Nothing changed."])
        XCTAssertEqual(queued.map(\.good), [true, true, false])
        XCTAssertEqual(BackupTexts.lines("Couldn't switch.\nBackup saved.").map(\.good), [false, true])
        // What the save sheet says the file holds follows the keys switch: the Home WireGuard tunnel only with keys.
        XCTAssertTrue(BackupTexts.saveFacts(full(), keys: true).hasSuffix("3 own servers and the Home WireGuard tunnel."))
        XCTAssertTrue(BackupTexts.saveFacts(full(), keys: false).hasSuffix("and 3 own servers."))
        XCTAssertTrue(BackupTexts.saveFacts(full(), keys: false).hasPrefix("One file, locked with a passphrase you choose. It holds 6 routes"))
    }

    /// A file written where the folder around it couldn't be synced is not a plain "Backup saved.": the sheet has a
    /// sentence of its own for it, and it doesn't count as a plain success.
    func testABackupWrittenButNotConfirmedIsNotSaidPlainlySaved() {
        XCTAssertNotEqual(BackupTexts.savedUnconfirmed, BackupTexts.saved)
        XCTAssertFalse(BackupTexts.savedUnconfirmed.hasPrefix("Backup saved."))
        XCTAssertFalse(BackupTexts.isGood(BackupTexts.savedUnconfirmed))
    }

    func testRestoreNotesPutCountedDNSChangesInTheExistingList() {
        var setup = Setup()
        setup.routes = []
        let plan = Backup.Plan(setup: setup, holds: Backup.Summary(setup), replaces: Backup.Summary(setup),
                               weakens: ["The DNS filter is turned off."])
        let changes: [RestoreComparison.RuleChange] = [
            .added(["corp.lan", "office.lan", "test.lan"]),
            .removed(["old.lan"]),
            .changed(["lab.lan", "vpn.lan"]),
        ]
        var coverage = RestoreTraffic.Coverage()
        coverage.unknownDefault = true
        let comparison = RestoreComparison(losses: RestoreTraffic.Losses(), coverage: coverage, ruleChanges: changes)
        XCTAssertEqual(BackupTexts.restoreNotes(plan, accounts: [:], tunnelUp: true, comparison: comparison), [
            "The DNS filter is turned off.",
            "3 DNS rules added for corp.lan, office.lan and test.lan.",
            "1 DNS rule removed: old.lan.",
            "2 DNS rules changed to another server or another tunnel: lab.lan and vpn.lan.",
            "unbraid couldn't check every route. Some traffic may take a different route after restoring.",
            "The VPN reconnects for a moment.",
        ])

        let complete = RestoreComparison(losses: RestoreTraffic.Losses(), coverage: RestoreTraffic.Coverage(),
                                         ruleChanges: [.added(["corp.lan"])])
        XCTAssertEqual(BackupTexts.restoreNotes(plan, accounts: [:], tunnelUp: false, comparison: complete),
                       ["The DNS filter is turned off.", "1 DNS rule added for corp.lan."])
    }

    /// a rule that changed says where it points now, in one sentence for one and for many, and
    /// never says a server answered a name or that protection applied: nothing has seen either.
    func testRestoreRuleChangeNotesNeverSayAServerAnswered() {
        var setup = Setup()
        setup.routes = []
        let plan = Backup.Plan(setup: setup, holds: Backup.Summary(setup), replaces: Backup.Summary(setup))
        let changes: [RestoreComparison.RuleChange] = [.added(["corp.lan"]), .removed(["old.lan"]), .changed(["lab.lan"])]
        let comparison = RestoreComparison(losses: RestoreTraffic.Losses(), coverage: RestoreTraffic.Coverage(),
                                           ruleChanges: changes)
        let notes = BackupTexts.restoreNotes(plan, accounts: [:], tunnelUp: false, comparison: comparison)
        XCTAssertEqual(notes, ["1 DNS rule added for corp.lan.", "1 DNS rule removed: old.lan.",
                               "1 DNS rule changed to another server or another tunnel: lab.lan."])
        for note in notes {
            XCTAssertFalse(note.lowercased().contains("answer"), "Nothing has seen a lookup answered. \(note)")
            XCTAssertFalse(note.lowercased().contains("applied"), "No protection is claimed. \(note)")
        }
        let many = RestoreComparison(losses: RestoreTraffic.Losses(), coverage: RestoreTraffic.Coverage(),
                                     ruleChanges: [.changed(["lab.lan", "vpn.lan", "work.lan"])])
        XCTAssertEqual(BackupTexts.restoreNotes(plan, accounts: [:], tunnelUp: false, comparison: many),
                       ["3 DNS rules changed to another server or another tunnel: lab.lan, vpn.lan and work.lan."])
    }

    /// Today's bytes: the restore sheet builds no comparison, so no rule line is said at all.
    func testRestoreNotesWithoutAComparisonSayNoDNSRule() {
        var setup = Setup()
        setup.routes = []
        setup.prefs.dnsRules = [DnsRule(names: "lab.lan", server: "192.0.2.54", via: .wireGuard)]
        let plan = Backup.Plan(setup: setup, holds: Backup.Summary(setup), replaces: Backup.Summary(setup),
                               weakens: ["The DNS filter is turned off."])
        let notes = BackupTexts.restoreNotes(plan, accounts: [:], tunnelUp: false)
        XCTAssertEqual(notes.map { Array($0.utf8) }, ["The DNS filter is turned off."].map { Array($0.utf8) })
        XCTAssertFalse(notes.contains { $0.contains("DNS rule") }, "\(notes)")
    }

    func testRestoreListWithoutDNSRulesKeepsItsBytes() {
        var setup = Setup()
        setup.routes = []
        let plan = Backup.Plan(setup: setup, holds: Backup.Summary(setup), replaces: Backup.Summary(setup),
                               summaryWarnings: ["This restore adds AdGuard DNS as your DNS filter."],
                               weakens: ["The DNS filter is turned off."])
        var coverage = RestoreTraffic.Coverage()
        coverage.unknownDefault = true
        let comparison = RestoreComparison(losses: RestoreTraffic.Losses(), coverage: coverage)
        let expected = ["The DNS filter is turned off.", "The VPN reconnects for a moment."].map { Array($0.utf8) }
        let current = BackupTexts.restoreNotes(plan, accounts: [:], tunnelUp: true, includeSummaryWarnings: false)
        let compared = BackupTexts.restoreNotes(plan, accounts: [:], tunnelUp: true,
                                                includeSummaryWarnings: false, comparison: comparison)
        XCTAssertEqual(current.map { Array($0.utf8) }, expected)
        XCTAssertEqual(compared.map { Array($0.utf8) }, expected)
    }

    func testRestoreSummaryWarnsAboutManualRulesAndTailnetDNS() throws {
        var current = Setup()
        current.prefs.dnsRules = [
            .init(names: "old.lan", server: "192.168.178.53", via: .wireGuard),
            .init(names: "changed.lan", server: "192.168.178.53", via: .wireGuard),
        ]
        var restored = current
        restored.prefs.dnsRules = [
            .init(names: "new.lan", server: "192.168.178.53", via: .wireGuard),
            .init(names: "changed.lan", server: "192.168.178.54", via: .wireGuard),
        ]
        restored.prefs.tailnetDns = false
        let now = Date()
        let plan = Backup.plan(onto: current, from: try read(restored), keepPrevious: false, now: now, judge: false)
        XCTAssertEqual(plan.summaryWarnings, [
            "1 DNS rule added for new.lan.",
            "1 DNS rule removed: old.lan.",
            "1 DNS rule changed to another server or another tunnel: changed.lan.",
            "This restore turns off Use your tailnet's rules.",
        ])
        XCTAssertTrue(Backup.plan(onto: restored, from: try read(restored), keepPrevious: false, now: now,
                                  judge: false).summaryWarnings.isEmpty)
    }

    func testTheRestoreNotesSayOnlyWhatIsTrue() throws {
        let mullvad = ["mullvad": "blob"]
        // The backup without keys, onto this Mac with nothing set up: three servers wait, the provider route waits for a
        // sign-in, and protection changes.
        let c = try read(full(), keys: false)
        let plan = Backup.plan(onto: Setup(), from: c, keepPrevious: true, now: .now)
        XCTAssertEqual(BackupTexts.restoreNotes(plan, accounts: [:], tunnelUp: true), [
            "This restore adds AdGuard DNS as your DNS filter.",
            "\"Home box\", \"Office\" and \"Outline é\" need their config again before their apps can connect.",
            "Routes on a provider you aren't signed in to stay blocked until you sign in.",
            "The kill switch or Connect on Demand setting changes, so the VPN restarts.",
        ])
        // The "nl" route has no provider set: the default one, which has to be signed in to as well.
        let nlProvider = try XCTUnwrap(c.setup.route("nl")).loc.provider
        XCTAssertEqual(BackupTexts.restoreNotes(plan, accounts: [nlProvider: "a", "mullvad": "b"], tunnelUp: false).count, 2)
        // With keys and the same protection, connected: only the reconnect.
        var here = full()
        here.prefs = c.setup.prefs
        let same = Backup.plan(onto: here, from: try read(full()), keepPrevious: false, now: .now)
        XCTAssertFalse(same.protectionChanges)
        XCTAssertEqual(BackupTexts.restoreNotes(same, accounts: [nlProvider: "a"].merging(mullvad) { $1 }, tunnelUp: true), ["The VPN reconnects for a moment."])
        XCTAssertEqual(BackupTexts.restoreNotes(same, accounts: [nlProvider: "a"].merging(mullvad) { $1 }, tunnelUp: false), [])
        // One server: singular.
        var one = full()
        one.servers = [OwnServer(id: "s1", wg: wg)]; one.routes.removeAll { $0.id == "o1" || $0.id == "x1" }
        one.apps = one.apps.filter { $0.value != "x1" && $0.value != "o1" }; one.sites = [:]; one.profiles = []; one.profile = nil
        let single = Backup.plan(onto: Setup(), from: try read(one, keys: false), keepPrevious: false, now: .now)
        XCTAssertEqual(BackupTexts.restoreNotes(single, accounts: [nlProvider: "a", "mullvad": "b"], tunnelUp: false),
                       ["This restore adds AdGuard DNS as your DNS filter.", "\"Home box\" needs its config again before its apps can connect."])
        // A backup with keys and no Home WireGuard tunnel removes this Mac's: said by name. Without keys it stays.
        var noHome = full()
        noHome.home.wg = nil
        let withHome = here.with { $0.home.wg = self.homeWg }
        let dropped = Backup.plan(onto: withHome, from: try read(noHome), keepPrevious: true, now: .now)
        XCTAssertTrue(dropped.dropsHome)
        XCTAssertEqual(BackupTexts.restoreNotes(dropped, accounts: [nlProvider: "a"].merging(mullvad) { $1 }, tunnelUp: false),
                       ["The Home WireGuard tunnel on this Mac is removed: this backup has none."])
        XCTAssertFalse(Backup.plan(onto: withHome, from: try read(noHome, keys: false), keepPrevious: true, now: .now).dropsHome)
        XCTAssertFalse(Backup.plan(onto: withHome, from: try read(full()), keepPrevious: true, now: .now).dropsHome)
    }

    func testRestoreWarnsBeforeAllowingDirectPing() throws {
        var on = Setup()
        on.prefs = try JSONDecoder().decode(Prefs.self, from: Data(#"{"directPing":true}"#.utf8))
        let off = Setup()
        for keys in [false, true] {
            for keep in [false, true] {
                for (old, next, warn) in [(off, on, true), (on, on, false), (on, off, false)] {
                    let plan = Backup.plan(onto: old, from: try read(next, keys: keys), keepPrevious: keep, now: .now, judge: false)
                    XCTAssertEqual(plan.setup.prefs, next.prefs)
                    let notes = plan.summaryWarnings.filter { $0.contains("ping") }
                    XCTAssertEqual(notes.count, warn ? 1 : 0)
                    if warn {
                        XCTAssertTrue(notes.first?.contains("real address") == true)
                        XCTAssertTrue(notes.first?.contains("outside the VPN") == true)
                    }
                }
            }
        }
    }

    func testRestoreNamesTheEffectiveDNSFilterItAddsOrChanges() throws {
        func notes(_ old: Setup, _ new: Setup) throws -> [String] {
            let plan = Backup.plan(onto: old, from: try read(new), keepPrevious: false, now: .now, judge: false)
            return BackupTexts.restoreNotes(plan, accounts: [:], tunnelUp: false)
        }
        var adguard = Setup(); adguard.prefs.filter = Filter(id: "adguard", routes: true)
        XCTAssertTrue(try notes(Setup(), adguard).contains("This restore adds AdGuard DNS as your DNS filter."))
        let next = adguard.with { $0.prefs.filter = Filter(id: "nextdns", value: "A1b2c3", routes: true) }
        XCTAssertTrue(try notes(adguard, next).contains("Your DNS filter changes to NextDNS profile A1b2c3."))
        let own = adguard.with { $0.prefs.filter = Filter(id: "own", value: "https://DNS.example/private-token", routes: true) }
        let legacy = own.with { $0.prefs.filter = Filter(); $0.prefs.customDns = ["https://dns.example:443/private-token"] }
        let restoringOwn = try notes(adguard, own)
        XCTAssertTrue(restoringOwn.contains("Your DNS filter changes to dns.example."))
        XCTAssertFalse(restoringOwn.joined().contains("private-token"))
        XCTAssertFalse(try notes(legacy, own).joined().contains("DNS filter"))
    }

    func testRestoreNamesOnlyTheHomeTunnelItWillAdd() throws {
        let server = full().with { $0.home.wg = nil }
        let home = server.with { $0.home.wg = homeWg; $0.home.wg?.name = self.wg.name }
        func notes(_ old: Setup, _ new: Setup, keys: Bool = true) throws -> [String] {
            let plan = Backup.plan(onto: old, from: try read(new, keys: keys), keepPrevious: false, now: .now, judge: false)
            return BackupTexts.restoreNotes(plan, accounts: [:], tunnelUp: false).filter { $0.contains("Home WireGuard") }
        }
        let named = ["This restore adds a Home WireGuard tunnel at home.example.org:51820."]
        XCTAssertEqual(try notes(Setup(), home), named)
        let ipv6 = home.with { $0.home.wg?.endpoint = "[2001:db8::8]:51820" }
        XCTAssertEqual(try notes(Setup(), ipv6), ["This restore adds a Home WireGuard tunnel at [2001:db8::8]:51820."])
        XCTAssertEqual(try notes(server, home), named) // An own server with the same name is a different tunnel.
        XCTAssertEqual(try notes(Setup(), server), [])
        XCTAssertEqual(try notes(Setup(), home, keys: false), [])
        XCTAssertEqual(try notes(home, home, keys: false), [])
        XCTAssertEqual(try notes(home, home), [])
    }

    func testRestoreNamesMullvadDisguiseTurningOffForRetainedRoutes() throws {
        let plain = full()
        let disguised = plain.with { $0.opts["mullvad"] = ["disguise": "on"] }
        let alternate = plain.with { $0.opts["mullvad"] = ["disguise": "shadowsocks"] }
        let settingsOnly = plain.with { $0.routes.removeAll { $0.id == "m1" }; $0.apps["org.example.c"] = nil; $0.profiles[1].apps = [:] }
        func warned(_ old: Setup, _ new: Setup, keep: Bool = false) throws -> Bool {
            let plan = Backup.plan(onto: old, from: try read(new), keepPrevious: keep, now: .now, judge: false)
            return BackupTexts.restoreNotes(plan, accounts: [:], tunnelUp: false).contains { $0.contains("Mullvad Disguise turns off") }
        }
        XCTAssertTrue(try warned(disguised, plain))
        XCTAssertFalse(try warned(disguised, alternate))
        XCTAssertFalse(try warned(disguised, settingsOnly))
        XCTAssertTrue(try warned(disguised, settingsOnly, keep: true))
        let replacedId = settingsOnly.with { $0.routes.append(Route(id: "m1", loc: Location(provider: "nord", countryCode: "NL", country: "Netherlands"))) }
        XCTAssertFalse(try warned(disguised, replacedId))
        XCTAssertTrue(try warned(disguised, replacedId, keep: true))
        XCTAssertFalse(try warned(settingsOnly.with { $0.opts = disguised.opts }, settingsOnly))
    }

    func testRestoreDropsSharedEndingsFromTheSetupAndEveryImportedProfile() throws {
        var incoming = full()
        incoming.sites = ["co.uk": BLOCK, "ordinary.example": DIRECT]
        incoming.profiles[0].sites = ["co.uk": DIRECT, "github.io": BLOCK, "work.example": DIRECT]
        incoming.profiles[1].sites = ["org.uk": BLOCK]
        let now = Date.now
        let file = Backup.export(incoming, app: "1.2.0", created: now, keys: true)
        let url = FileManager.default.temporaryDirectory.appending(path: "unbraid-\(UUID().uuidString).unbraidbackup")
        defer { try? FileManager.default.removeItem(at: url) }
        try BackupFile.save(incoming, app: "1.2.0", keys: true, passphrase: "restore fixture", to: url, now: now, passwords: [:])
        let inside = try BackupFile.open(Data(contentsOf: url), passphrase: "restore fixture")
        XCTAssertEqual(inside, file)
        XCTAssertTrue(String(decoding: inside, as: UTF8.self).contains("\"co.uk\""))
        let content = try Backup.read(inside)
        XCTAssertEqual(content.setup.sites, ["ordinary.example": DIRECT])
        XCTAssertEqual(content.setup.profiles[0].sites, ["work.example": DIRECT])
        XCTAssertEqual(content.setup.profiles[1].sites, [:])
        XCTAssertEqual(content.summary.websites, 2, "One in the setup, one in a profile")
        let local = Setup(sites: ["co.uk": BLOCK])
        let plan = Backup.plan(onto: local, from: content, keepPrevious: true, now: .now)
        XCTAssertEqual(plan.setup.sites, ["ordinary.example": DIRECT])
        XCTAssertEqual(plan.setup.profiles.last?.sites, ["co.uk": BLOCK])
        XCTAssertEqual(try JSONDecoder().decode(Setup.self, from: JSONEncoder().encode(local)).sites, ["co.uk": BLOCK])
    }

    func testASkippedWebsiteOfTheProfileInUseCountsOnce() throws {
        var incoming = full()
        incoming.sites = ["co.uk": BLOCK]
        for i in incoming.profiles.indices { incoming.profiles[i].sites = incoming.profiles[i].name == incoming.profile ? incoming.sites : [:] }
        XCTAssertTrue(incoming.profiles.contains { $0.name == incoming.profile })
        XCTAssertEqual(try read(incoming).skippedSites.ruleCount, 1)
    }

    func testRestoreRejectsDamagedRulesEvenIfTheyWouldBeLeftOut() throws {
        var incoming = full()
        incoming.sites = ["co.uk": BLOCK]
        incoming.profiles[0].sites = ["co.uk": BLOCK]
        XCTAssertEqual(try read(incoming).setup.sites, [:])
        let badActive = try edited(incoming) { $0["sites"] = ["co.uk": "missing"] }
        XCTAssertThrowsError(try Backup.read(badActive))
        let badProfile = try edited(incoming) {
            var profiles = $0["profiles"] as? [[String: Any]] ?? []
            profiles[0]["sites"] = ["co.uk": "missing"]
            $0["profiles"] = profiles
        }
        XCTAssertThrowsError(try Backup.read(badProfile))
    }

    func testRestoreListsDistinctSkippedEndingsAndWarnsAboutBlock() throws {
        var incoming = full()
        incoming.sites = ["co.uk": DIRECT, "com.au": DIRECT]
        incoming.profiles[0].sites = ["co.uk": BLOCK, "github.io": DIRECT, "org.uk": DIRECT]
        let content = try read(incoming)
        let here = Setup(routes: incoming.routes.filter { $0.id == "m1" }, opts: ["mullvad": ["disguise": "on"]])
        var plan = Backup.plan(onto: here, from: content, keepPrevious: false, now: .now, judge: false)
        plan.weakens = Backup.weakens(here, plan.setup)
        let notes = BackupTexts.restoreNotes(plan, accounts: [:], tunnelUp: false)
        XCTAssertEqual(notes.first, "Restore will skip 5 website rules for 4 shared endings (co.uk, com.au, github.io and 1 more). An omitted rule blocked a shared ending in the backup. To block a specific site, add a Block rule for that site after restoring.")
        XCTAssertEqual(notes.dropFirst().first, "This restore adds AdGuard DNS as your DNS filter.")
        XCTAssertEqual(notes.dropFirst(2).first, "This restore adds a Home WireGuard tunnel at home.example.org:51820.")
        XCTAssertEqual(notes.dropFirst(3).first, "Mullvad Disguise turns off.")
        incoming.profiles[0].sites = [:]; incoming.sites = ["co.uk": DIRECT]
        let single = Backup.plan(onto: Setup(), from: try read(incoming), keepPrevious: false, now: .now, judge: false)
        XCTAssertEqual(BackupTexts.restoreNotes(single, accounts: [:], tunnelUp: false).first, "Restore will skip 1 website rule for a shared ending (co.uk).")
    }

    func testRestoreChecksRoutingAfterLeavingOutASharedEnding() throws {
        let before = Setup(sites: ["co.uk": BLOCK, "kept.co.uk": BLOCK])
        let content = try read(before)
        let plan = Backup.plan(onto: before, from: content, keepPrevious: false, now: .now, judge: false)
        XCTAssertEqual(plan.setup.sites, ["kept.co.uk": BLOCK])
        XCTAssertTrue(Backup.weakens(before, plan.setup).contains("1 website that is blocked now won't be."))
    }

    func testUnlockTellsAWrongPassphraseFromTheRest() throws {
        let file = try BackupFile.seal(Backup.export(full(), app: "1.2.0", created: .now, keys: false), passphrase: "right one", logN: 10, r: 8, p: 1)
        XCTAssertEqual(try Backup.unlock(file, passphrase: "right one").get().setup, Backup.contents(full(), keys: false))
        XCTAssertEqual(Backup.unlock(file, passphrase: "wrong one").error, Backup.Refusal(message: "That passphrase doesn't open this backup", wrongPassphrase: true))
        var cut = file; cut.removeLast()
        XCTAssertEqual(Backup.unlock(cut, passphrase: "right one").error, Backup.Refusal(message: "This backup is damaged and can't be opened"))
        // Opens, but what is inside isn't this Mac's.
        let android = try BackupFile.seal(Data(#"{"format":1,"app":"2.9.1","created":1,"setup":{"version":2}}"#.utf8), passphrase: "p", logN: 10, r: 8, p: 1)
        XCTAssertEqual(Backup.unlock(android, passphrase: "p").error?.message, Backup.Failure.otherPlatform.message)
        XCTAssertEqual(Backup.unlock(android, passphrase: "p").error?.wrongPassphrase, false)
    }

    func testABackupIsWrittenInOneStepForTheUserOnly() throws {
        let dir = FileManager.default.temporaryDirectory.appending(path: "backup-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appending(path: BackupTexts.fileName(.now))
        try BackupFile.save(full(), app: "1.2.0", keys: false, passphrase: "correct horse battery staple", to: url)
        let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
        XCTAssertEqual((attrs[.posixPermissions] as? NSNumber)?.intValue, 0o600)
        let data = try BackupFile.readChosen(url)
        let c = try Backup.read(BackupFile.open(data, passphrase: "correct horse battery staple"))
        XCTAssertEqual(c.setup, Backup.contents(full(), keys: false))
        XCTAssertFalse(String(decoding: data, as: UTF8.self).contains("Home box"))
        // Saved again over it: replaced whole, nothing left beside it.
        try BackupFile.write(Data("UNBRAID-BACKUP\nsecond".utf8), to: url)
        XCTAssertEqual(try Data(contentsOf: url), Data("UNBRAID-BACKUP\nsecond".utf8))
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: dir.path), [url.lastPathComponent])
        XCTAssertTrue(BackupFile.looksLikeBackup(at: url))
        // A name as long as a file name may be (255 bytes): the file beside it while writing has a short name of its own.
        let longest = dir.appending(path: String(repeating: "b", count: 255 - BackupFile.fileExtension.count - 1) + "." + BackupFile.fileExtension)
        try BackupFile.write(Data("UNBRAID-BACKUP\nlong".utf8), to: longest)
        XCTAssertEqual(try Data(contentsOf: longest), Data("UNBRAID-BACKUP\nlong".utf8))
        try FileManager.default.removeItem(at: longest)
        // A folder that can't be written: an error, and nothing written.
        XCTAssertThrowsError(try BackupFile.write(Data("x".utf8), to: dir.appending(path: "missing/file")))
        // Chosen files that aren't backups, or are too large to be, are refused before being read whole.
        let other = dir.appending(path: "other.conf")
        try Data("[Interface]\n".utf8).write(to: other)
        XCTAssertFalse(BackupFile.looksLikeBackup(at: other))
        XCTAssertThrowsError(try BackupFile.readChosen(other)) { XCTAssertEqual($0 as? BackupFile.Failure, .notABackup) }
        let big = dir.appending(path: "big.unbraidbackup")
        FileManager.default.createFile(atPath: big.path, contents: nil)
        let h = try FileHandle(forWritingTo: big)
        try h.truncate(atOffset: UInt64(BackupFile.maxSize + 1)); try h.close()
        XCTAssertThrowsError(try BackupFile.readChosen(big)) { XCTAssertEqual($0 as? BackupFile.Failure, .tooLarge) }
    }
}

private extension Setup {
    func with(_ change: (inout Setup) -> Void) -> Setup { var s = self; change(&s); return s }
}

private extension Result {
    var error: Failure? { if case .failure(let e) = self { e } else { nil } }
}

private extension Backup.Content {
    func with(_ change: (inout Backup.Content) -> Void) -> Backup.Content { var c = self; change(&c); return c }
}

// MARK: Via

extension BackupTests {
    private var second: WgPeer {
        try! WgConf.parse("[Interface]\nPrivateKey = \(key)\nAddress = 10.0.0.3/32\n[Peer]\nPublicKey = \(peerKey)\nEndpoint = 198.51.100.7:51820\nAllowedIPs = 0.0.0.0/0\n", name: "Second box")
    }
    private var third: WgPeer {
        try! WgConf.parse("[Interface]\nPrivateKey = \(key)\nAddress = 10.0.0.4/32\n[Peer]\nPublicKey = \(peerKey)\nEndpoint = 198.51.100.8:51820\nAllowedIPs = 0.0.0.0/0\n", name: "Third box")
    }

    private func throughAnother() -> Setup {
        Setup(routes: [Route(id: "a", wg: wg, hue: 1), Route(id: "b", wg: second, hue: 2, via: "a")], defaultRoute: "a", apps: ["org.example.x": "b"])
    }

    func testAViaSurvivesABackupAndIsSavedAsFormat4() throws {
        let s = throughAnother()
        let data = Backup.export(s, app: "1.2.0", created: .now, keys: true)
        let top = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(top["format"] as? Int, 1, "the backup's own format is unchanged")
        XCTAssertEqual((top["mac"] as? [String: Any])?["version"] as? Int, 4)
        let back = try Backup.read(data)
        XCTAssertEqual(back.setup.route("b")?.via, "a")
        // A backup from a build that knows a newer format is refused whole, as before.
        XCTAssertEqual(failure { try Backup.read(self.edited(s) { $0["version"] = Setup.format + 1 }) }, .newer)
    }

    func testAViaThatCantBeUsedIsRefusedBeforeAnythingChanges() throws {
        var gone = throughAnother(); gone.routes[1].via = "nowhere"
        XCTAssertNoThrow(try Backup.valid(gone), "a route whose first route was removed is saved as it is and stays blocked")
        var itself = throughAnother(); itself.routes[1].via = "b"
        XCTAssertTrue(refused(itself).contains("goes through a route"))
        // A loop, and a chain of three.
        var loop = throughAnother(); loop.routes[0].via = "b"
        XCTAssertTrue(refused(loop).contains("goes through a route"))
        var chain = throughAnother(); chain.routes.append(Route(id: "c", wg: third, hue: 3, via: "b"))
        XCTAssertTrue(refused(chain).contains("goes through a route"))
        var ts = throughAnother(); ts.routes.append(Route(id: "t", tsExit: "100.64.0.1", tsName: "box")); ts.routes[1].via = "t"
        XCTAssertTrue(refused(ts).contains("goes through a route"))
        var pia = throughAnother(); pia.routes[1] = Route(id: "b", loc: Location(provider: "pia", countryCode: "NL", country: "Netherlands"), hue: 2, via: "a")
        XCTAssertTrue(refused(pia).contains("goes through a route"))
        // One tunnel by a provider's multi-hop between two routes of another provider or an own server's.
        var native = throughAnother(); native.routes[1].viaNative = true
        XCTAssertTrue(refused(native).contains("goes through a route"))
        XCTAssertNoThrow(try Backup.valid(throughAnother()))
    }

    /// Keeping this Mac's setup as a profile gives its routes new ids where the backup uses theirs for something else:
    /// a route's Via follows its entry to the new id.
    func testRestoreKeepingTheCurrentSetupRemapsItsVia() throws {
        let current = throughAnother()
        // The backup uses the ids a and b for other servers, and has its own Via between them.
        let other = Setup(routes: [Route(id: "a", wg: third, hue: 1), Route(id: "b", wg: wg, hue: 2, via: "a")], defaultRoute: "a", apps: ["org.example.y": "b"])
        let plan = Backup.plan(onto: current, from: try read(other), keepPrevious: true, now: .now, judge: false)
        let s = plan.setup
        XCTAssertEqual(s.routes.count, 4)
        XCTAssertEqual(s.route("b")?.via, "a", "the backup's own Via is as it was")
        let moved = s.routes.filter { $0.wg == second }, entry = s.routes.filter { $0.wg == wg && $0.id != "b" }
        XCTAssertEqual(moved.count, 1); XCTAssertEqual(entry.count, 1)
        XCTAssertNotEqual(entry[0].id, "a")
        XCTAssertEqual(moved[0].via, entry[0].id, "this Mac's route goes through its own entry, not the backup's")
        XCTAssertNoThrow(try Backup.valid(s), "the setup that results can be saved as a backup and restored again")
        // The kept profile names the new ids.
        let kept = try XCTUnwrap(s.profiles.first { $0.name == plan.keptAs })
        XCTAssertEqual(kept.apps["org.example.x"], moved[0].id)
    }

    /// A route that is the very same one in both setups keeps its id and its Via.
    func testARouteTheBackupAlsoHasKeepsItsViaWhenKept() throws {
        let current = throughAnother()
        var backup = throughAnother()
        backup.routes.append(Route(id: "c", wg: third, hue: 3))
        let plan = Backup.plan(onto: current, from: try read(backup), keepPrevious: true, now: .now, judge: false)
        XCTAssertEqual(plan.setup.routes.map(\.id), ["a", "b", "c"])
        XCTAssertEqual(plan.setup.route("b")?.via, "a")
    }

    /// A Via to a route this Mac no longer has never ends up on a route of the backup that has that id.
    func testAViaToARemovedRouteIsNeverAttachedToAnotherRoute() throws {
        var current = throughAnother()
        current.routes[1].via = "ghost"
        let other = Setup(routes: [Route(id: "ghost", wg: third, hue: 1), Route(id: "b", wg: wg, hue: 2)], defaultRoute: "ghost", apps: ["org.example.y": "b"])
        let plan = Backup.plan(onto: current, from: try read(other), keepPrevious: true, now: .now, judge: false)
        let moved = try XCTUnwrap(plan.setup.routes.first { $0.wg == second })
        XCTAssertNotNil(moved.via)
        XCTAssertNil(plan.setup.route(moved.via ?? ""), "it points at nothing, so it stays blocked")
    }

    /// A removed native-hop entry is saved like a removed two-tunnel one; a one-tunnel flag with no Via is damage.
    func testADanglingNativeHopIsSavedAndAFlagWithoutAViaIsRefused() throws {
        var s = Setup(routes: [Route(id: "a", wg: wg, hue: 1), Route(id: "x", loc: Location(provider: "ivpn", countryCode: "DE", country: "Germany"), hue: 2, via: "gone", viaNative: true)],
                      defaultRoute: "a", apps: [:])
        XCTAssertNoThrow(try Backup.valid(s))
        let back = try read(s)
        XCTAssertTrue(back.setup.route("x")?.viaNative == true, "kept through a save and a restore")
        s.routes[1].via = nil
        XCTAssertTrue(refused(s).contains("damaged"))
    }

    /// A Via of the backup that points at nothing doesn't attach to this Mac's route with that id.
    func testABackupsDanglingViaNeverAttachesToThisMacsRoute() throws {
        let current = Setup(routes: [Route(id: "a", wg: wg, hue: 1), Route(id: "ghost", wg: third, hue: 2)], defaultRoute: "a", apps: ["org.example.x": "ghost"])
        var backup = Setup(routes: [Route(id: "a", wg: wg, hue: 1), Route(id: "b", wg: second, hue: 2, via: "ghost")], defaultRoute: "a", apps: ["org.example.y": "b"])
        backup.routes[1].via = "ghost"
        let plan = Backup.plan(onto: current, from: try read(backup), keepPrevious: true, now: .now, judge: false)
        let b = try XCTUnwrap(plan.setup.route("b"))
        XCTAssertNotNil(b.via)
        XCTAssertNil(plan.setup.route(b.via ?? ""), "still pointing at nothing")
    }
}

// MARK: Proxy servers

extension BackupTests {
    private static let proxyItem = "0F6C7A44-5B1E-4B7C-9D0A-3E2B1C4D5E6F", proxyPassword = "pr0xy-pass"

    private func proxyRoute(_ id: String = "p1", username: String? = "me", item: String = BackupTests.proxyItem) -> Route {
        Route(id: id, socks5: Socks5Profile(name: "Office proxy", host: "203.0.113.20", port: 1080, username: username, item: item), hue: 4)
    }

    private func withProxy() -> Setup {
        var s = full()
        s.routes.append(proxyRoute())
        s.apps["org.example.p"] = "p1"
        return s
    }

    private func encodedSetup(_ s: Setup) throws -> [String: Any] { try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(s)) as? [String: Any]) }

    /// The setup file holds the proxy server but never its password, and is written as format 7: the build before reads
    /// up to 4, so it refuses the file whole (shown as saved by a newer unbraid, never written over) instead of reading it.
    func testAProxyRouteIsSavedAsFormat7WithoutItsPassword() throws {
        let s = withProxy()
        let json = try encodedSetup(s)
        XCTAssertEqual(json["version"] as? Int, 7)
        let route = try XCTUnwrap((json["routes"] as? [[String: Any]])?.first { $0["id"] as? String == "p1" })
        XCTAssertEqual(Set(try XCTUnwrap(route["socks5"] as? [String: Any]).keys), ["name", "host", "port", "username", "item"])
        XCTAssertFalse(String(decoding: try JSONEncoder().encode(s), as: UTF8.self).contains(Self.proxyPassword))
        XCTAssertEqual(try JSONDecoder().decode(Setup.self, from: JSONEncoder().encode(s)).route("p1"), proxyRoute())
        XCTAssertThrowsError(try JSONDecoder().decode(Setup.self, from: JSONSerialization.data(withJSONObject: json.merging(["version": Setup.format + 1]) { $1 })))
        // Without one, nothing about it is written: the format is the one it was.
        XCTAssertEqual(try encodedSetup(full())["version"] as? Int, 2)
        XCTAssertNil((try encodedSetup(full())["routes"] as? [[String: Any]])?.first { $0["socks5"] != nil })
    }

    /// Why a proxy route needs a format of its own: a build that doesn't know a route's kind reads it as a provider route
    /// (its place), so the apps on it would go there.
    func testARouteOfAnUnknownKindIsReadAsAProviderRoute() throws {
        let json = #"{"routes":[{"id":"p1","hue":4,"loc":{"provider":"nord"},"socks9":{"name":"Office proxy","host":"203.0.113.20","port":1080}}],"defaultRoute":"p1","apps":{"org.example.p":"p1"}}"#
        let s = try JSONDecoder().decode(Setup.self, from: Data(json.utf8))
        XCTAssertEqual(s.route("p1")?.imported, false)
        XCTAssertEqual(s.route("p1")?.loc.provider, "nord")
        XCTAssertEqual(s.apps["org.example.p"], "p1")
    }

    func testWithKeysAProxyPasswordComesBackUnderANewItem() throws {
        let data = Backup.export(withProxy(), app: "1.2.0", created: .now, keys: true, passwords: [Self.proxyItem: Self.proxyPassword, "other": "unrelated"])
        let top = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(top["socks5"] as? [String: String], [Self.proxyItem: Self.proxyPassword], "only its own routes' passwords")
        XCTAssertEqual((top["mac"] as? [String: Any])?["version"] as? Int, 7)
        let back = try Backup.read(data)
        let item = try XCTUnwrap(back.setup.route("p1")?.socks5?.item)
        XCTAssertNotEqual(item, Self.proxyItem, "a restore never writes over a password this Mac keeps")
        XCTAssertEqual(back.passwords, [item: Self.proxyPassword])
        XCTAssertFalse(back.setup.route("p1")?.keyless ?? true)
        var expected = proxyRoute(); expected.socks5?.item = item
        XCTAssertEqual(back.setup.route("p1"), expected)
        XCTAssertEqual(back.setup.apps["org.example.p"], "p1")
        // Two routes on one proxy server's login keep sharing it.
        var two = withProxy(); two.routes.append(proxyRoute("p2")); two.apps["org.example.q"] = "p2"
        let both = try Backup.read(Backup.export(two, app: "1.2.0", created: .now, keys: true, passwords: [Self.proxyItem: Self.proxyPassword]))
        XCTAssertEqual(both.setup.route("p1")?.socks5?.item, both.setup.route("p2")?.socks5?.item)
        XCTAssertEqual(both.passwords.count, 1)
    }

    func testWithoutKeysAProxyRouteWaitsForItsPassword() throws {
        var s = withProxy(); s.routes.append(proxyRoute("p2", username: nil, item: UUID().uuidString)); s.apps["org.example.q"] = "p2"
        let data = Backup.export(s, app: "1.2.0", created: .now, keys: false, passwords: [Self.proxyItem: Self.proxyPassword])
        XCTAssertFalse(String(decoding: data, as: UTF8.self).contains(Self.proxyPassword))
        let back = try Backup.read(data)
        XCTAssertEqual(back.passwords, [:])
        XCTAssertEqual(back.setup.route("p1")?.keyless, true)
        XCTAssertEqual(back.setup.route("p1")?.socks5?.username, "me", "only the password is typed again")
        XCTAssertNil(back.setup.route("p1")?.own, "it waits on the route itself, not on an own server")
        XCTAssertEqual(back.setup.route("p2")?.keyless, false, "one without a login holds nothing secret")
        XCTAssertEqual(back.setup.servers.count, full().servers.count)
        // A backup with keys whose password this Mac couldn't read: that route waits too.
        let missing = try Backup.read(Backup.export(withProxy(), app: "1.2.0", created: .now, keys: true, passwords: [:]))
        XCTAssertEqual(missing.setup.route("p1")?.keyless, true)
        XCTAssertEqual(missing.passwords, [:])
    }

    func testAProxyRouteFromAFileIsChecked() throws {
        XCTAssertNoThrow(try Backup.valid(withProxy()))
        for (change, why) in [({ (r: inout Route) in r.socks5?.host = "proxy example" }, "host"), ({ $0.socks5?.port = 70000 }, "port"),
                              ({ $0.socks5?.username = "" }, "empty username"), ({ $0.socks5?.item = "x" }, "item"), ({ $0.socks5?.name = " " }, "name"),
                              ({ $0.own = "s1" }, "own server"), ({ $0.ss = SsProfile(name: "x", server: "203.0.113.5", port: 1, method: "aes-256-gcm", password: "p") }, "two exits"),
                              ({ $0.socks5?.username = nil; $0.keyless = true }, "waits for a password it doesn't have"),
                              ({ $0.socks5?.proxyApp = "" }, "an empty proxy program")] as [((inout Route) -> Void, String)] {
            var s = withProxy()
            change(&s.routes[s.routes.count - 1])
            XCTAssertFalse(refused(s).isEmpty, why)
        }
        // Passwords only in a backup with keys, only for its own proxy servers' logins, and as long as a login takes.
        let keyless = try edited(withProxy(), keys: false) { _ in }
        var top = try XCTUnwrap(JSONSerialization.jsonObject(with: keyless) as? [String: Any])
        top["socks5"] = [Self.proxyItem: Self.proxyPassword]
        XCTAssertNotNil(failure { try Backup.read(JSONSerialization.data(withJSONObject: top)) })
        for passwords in [["other": "p"], [Self.proxyItem: String(repeating: "p", count: 256)]] {
            var keyed = try XCTUnwrap(JSONSerialization.jsonObject(with: Backup.export(withProxy(), app: "1.2.0", created: .now, keys: true)) as? [String: Any])
            keyed["socks5"] = passwords
            XCTAssertNotNil(failure { try Backup.read(JSONSerialization.data(withJSONObject: keyed)) })
        }
        // Nor for a route that waits for its password.
        var waiting = withProxy(); waiting.routes[waiting.routes.count - 1].keyless = true
        var keyedWaiting = try XCTUnwrap(JSONSerialization.jsonObject(with: Backup.export(waiting, app: "1.2.0", created: .now, keys: true)) as? [String: Any])
        keyedWaiting["socks5"] = [Self.proxyItem: Self.proxyPassword]
        XCTAssertNotNil(failure { try Backup.read(JSONSerialization.data(withJSONObject: keyedWaiting)) })
    }

    func testRestoringKeepsThisMacsProxyPasswordsWhereTheyAre() throws {
        var here = Setup(routes: [nl(), proxyRoute()], defaultRoute: "nl", apps: ["org.example.p": "p1"])
        here.profileSalt = UUID().uuidString
        let content = try Backup.read(Backup.export(withProxy(), app: "1.2.0", created: .now, keys: true, passwords: [Self.proxyItem: Self.proxyPassword]))
        let plan = Backup.plan(onto: here, from: content, keepPrevious: true, now: .now, judge: false)
        let items = plan.setup.routes.compactMap(\.socks5?.item)
        XCTAssertEqual(items.count, 2, "this Mac's proxy route is kept beside the backup's")
        XCTAssertTrue(items.contains(Self.proxyItem), "with its own item, so its password is still its own")
        XCTAssertEqual(Set(content.passwords.keys), Set(items).subtracting([Self.proxyItem]))
        // Saved and opened again: a backup with a proxy server is one that restores.
        let url = FileManager.default.temporaryDirectory.appending(path: "unbraid-\(UUID()).unbraidbackup")
        defer { try? FileManager.default.removeItem(at: url) }
        try BackupFile.save(withProxy(), app: "1.2.0", keys: true, passphrase: "correct horse battery staple", to: url, passwords: [Self.proxyItem: Self.proxyPassword])
    }
}

// MARK: Proxy servers, after review

extension BackupTests {
    /// A route that only waits for its config doesn't stop Connect: the config runs with its apps refused, so they stay
    /// in the tunnel. Anything else blocking every route still can't run.
    func testAPickWhoseRoutesOnlyWaitForTheirConfigStillRuns() throws {
        XCTAssertFalse(LinkPicker.nothingRuns(["p1": .keyLeftOut], active: 1))
        XCTAssertFalse(LinkPicker.nothingRuns(["p1": .keyLeftOut, "w1": .keyLeftOut], active: 2))
        XCTAssertTrue(LinkPicker.nothingRuns(["p1": .keyLeftOut, "nl": .signedOut("NordVPN")], active: 2))
        XCTAssertTrue(LinkPicker.nothingRuns(["nl": .waiting], active: 1))
        XCTAssertFalse(LinkPicker.nothingRuns(["nl": .waiting], active: 2))
        XCTAssertFalse(LinkPicker.nothingRuns([:], active: 0))
        // And the config it runs refuses the apps of the only route, the default included, never Direct.
        var s = Setup(routes: [proxyRoute()], defaultRoute: "p1", apps: ["org.example.p": "p1"])
        s.routes[0].keyless = true
        let app = Compiler.pattern(forPath: "/Applications/org.example.p.app")
        let config = try Compiler.compile(Compiler.Input(setup: s, links: [:], blocked: ["p1"], apps: ["org.example.p": [app]],
                                                         selfPattern: Compiler.pattern(forPath: "/Applications/unbraid.app"), tsSuffix: nil))
        let walk = try EngineWalk(config)
        XCTAssertEqual(walk.connect("/Applications/org.example.p.app/Contents/MacOS/main", name: nil, ip: EngineWalk.publicAddress), "reject")
        XCTAssertEqual(walk.connect("/usr/local/bin/other", name: nil, ip: EngineWalk.publicAddress), "reject")
    }

    func testAPasswordTheKeychainDidntTakeLeavesItsRouteWaiting() throws {
        var s = withProxy()
        s.routes.append(proxyRoute("p2", item: UUID().uuidString))
        let out = Backup.waiting(s, for: [Self.proxyItem])
        XCTAssertEqual(out.route("p1")?.keyless, true)
        XCTAssertEqual(out.route("p2")?.keyless, false)
        XCTAssertEqual(out.routes.filter { $0.socks5 == nil }, s.routes.filter { $0.socks5 == nil })
        XCTAssertEqual(Backup.waiting(s, for: []), s)
    }

}

// MARK: Restoring a proxy route this Mac has

extension BackupTests {
    /// This Mac's own backup with keys, restored keeping the setup: the proxy keeps this Mac's item and password (the
    /// backup's isn't used), so it is one route and one proxy server, and the kept profile uses it.
    func testRestoringTheSameProxyRouteKeepsOneCopy() throws {
        func proxyPlan(_ here: Setup, _ backup: Setup, keys: Bool, keepPrevious: Bool = true, held: Set<String> = [BackupTests.proxyItem]) throws -> (Backup.Content, Backup.Plan) {
            let content = try Backup.read(Backup.export(backup, app: "1.2.0", created: .now, keys: keys, passwords: [Self.proxyItem: Self.proxyPassword]))
            return (content, Backup.plan(onto: here, from: content, keepPrevious: keepPrevious, now: .now, held: held, judge: false))
        }
        var here = withProxy()
        here.routes.append(proxyRoute("p2")); here.apps["org.example.q"] = "p2"
        for keep in [true, false] {
            let (content, plan) = try proxyPlan(here, here, keys: true, keepPrevious: keep)
            XCTAssertEqual(plan.keptAs, keep ? "Previous" : nil)
            XCTAssertEqual(plan.setup.routes.filter { $0.socks5 != nil }.map(\.id), ["p1", "p2"], "no copy of this Mac's routes")
            XCTAssertEqual(plan.setup.proxyServers.map(\.item), [Self.proxyItem], "this Mac's item, with the password it has")
            XCTAssertEqual(plan.setup.routes.filter { $0.socks5 != nil }.map(\.keyless), [false, false])
            XCTAssertTrue(Set(plan.setup.routes.compactMap(\.socks5?.item)).isDisjoint(with: content.passwords.keys), "the backup's password is used nowhere")
            XCTAssertEqual(plan.setup.routes.map(\.id), content.setup.routes.map(\.id))
            XCTAssertNoThrow(try Backup.valid(plan.setup))
            if keep {
                XCTAssertEqual(plan.setup.profiles.last?.apps["org.example.p"], "p1", "Previous keeps the route on this Mac's item")
                XCTAssertEqual(plan.setup.profiles.last?.apps["org.example.q"], "p2")
            }
        }
    }

    /// Saved without keys and restored keeping the setup: the proxy route takes this Mac's item, where its password is,
    /// instead of waiting for it. Routes on one proxy whose proxy app differs (it is set per route) take it too.
    func testAProxyRouteSavedWithoutKeysTakesThisMacsPassword() throws {
        func proxyPlan(_ here: Setup, _ backup: Setup, keepPrevious: Bool) throws -> (Backup.Content, Backup.Plan) {
            let content = try Backup.read(Backup.export(backup, app: "1.2.0", created: .now, keys: false))
            return (content, Backup.plan(onto: here, from: content, keepPrevious: keepPrevious, now: .now, held: [Self.proxyItem], judge: false))
        }
        let (content, plan) = try proxyPlan(withProxy(), withProxy(), keepPrevious: true)
        XCTAssertEqual(content.setup.route("p1")?.keyless, true)
        XCTAssertEqual(plan.setup.routes.filter { $0.socks5 != nil }, withProxy().routes.filter { $0.socks5 != nil })
        XCTAssertEqual(plan.setup.proxyServers.count, 1)
        XCTAssertNoThrow(try Backup.valid(plan.setup))
        var apps = withProxy()
        apps.routes.append(proxyRoute("p2")); apps.apps["org.example.q"] = "p2"
        apps.routes[apps.routes.count - 1].socks5?.proxyApp = "org.example.proxy"
        let (_, each) = try proxyPlan(apps, apps, keepPrevious: true)
        XCTAssertEqual(each.setup.routes.filter { $0.socks5 != nil }, apps.routes.filter { $0.socks5 != nil })
    }

    func testWithoutKeepingAProxyRouteSavedWithoutKeysTakesThisMacsPassword() throws {
        let content = try Backup.read(Backup.export(withProxy(), app: "1.2.0", created: .now, keys: false))
        let plan = Backup.plan(onto: withProxy(), from: content, keepPrevious: false, now: .now, held: [Self.proxyItem], judge: false)
        XCTAssertNil(plan.keptAs)
        XCTAssertEqual(plan.setup.route("p1")?.keyless, false)
        XCTAssertEqual(plan.setup.route("p1")?.socks5, proxyRoute().socks5)
    }

    /// Where this Mac's password can't be known to be the right one, nothing is taken over: the backup's route waits for
    /// its password (without keys) or brings its own (with keys), as a restore did before this Mac's item was kept.
    func testNoProxyTakeoverWithoutOneSureMatch() throws {
        func plan(_ here: Setup, _ backup: Setup, keys: Bool = false, held: Set<String> = [BackupTests.proxyItem]) throws -> (Backup.Content, Backup.Plan) {
            let content = try Backup.read(Backup.export(backup, app: "1.2.0", created: .now, keys: keys, passwords: [Self.proxyItem: Self.proxyPassword]))
            return (content, Backup.plan(onto: here, from: content, keepPrevious: true, now: .now, held: held, judge: false))
        }
        func untouched(_ c: Backup.Content, _ p: Backup.Plan, _ ids: [String], file: StaticString = #filePath, line: UInt = #line) {
            for id in ids {
                XCTAssertEqual(p.setup.route(id)?.socks5?.item, c.setup.route(id)?.socks5?.item, id, file: file, line: line)
                XCTAssertEqual(p.setup.route(id)?.keyless, c.setup.route(id)?.keyless, id, file: file, line: line)
            }
        }
        // One backup item, two routes of this Mac on two items with different passwords: neither is known to be it.
        let other = "5D2C3B4A-1E0F-4A9B-8C7D-6E5F4A3B2C1D"
        var two = withProxy()
        two.routes.append(proxyRoute("p2", item: other)); two.routes.append(proxyRoute("p3"))
        var backup = two
        backup.routes[backup.routes.count - 2].socks5?.item = Self.proxyItem
        for (order, b) in [(1, backup), (2, { var r = backup; r.routes.reverse(); return r }())] {
            let (c, p) = try plan(two, b, held: [Self.proxyItem, other])
            untouched(c, p, ["p1", "p2", "p3"])
            XCTAssertEqual(c.setup.route("p1")?.keyless, true, "order \(order)")
        }
        // A route of the backup on that item that this Mac lacks, or has under another name.
        var more = withProxy()
        more.routes.append(proxyRoute("p3"))
        var (c, p) = try plan(withProxy(), more)
        untouched(c, p, ["p1", "p3"])
        var renamed = more
        renamed.routes[renamed.routes.count - 1].socks5?.name = "Other proxy"
        (c, p) = try plan(more, renamed)
        untouched(c, p, ["p1", "p3"])
        // A username that is the same to Swift but other bytes on the wire.
        var composed = withProxy(), decomposed = withProxy()
        composed.routes[composed.routes.count - 1].socks5?.username = "jos\u{E9}"
        decomposed.routes[decomposed.routes.count - 1].socks5?.username = "jose\u{301}"
        XCTAssertEqual(composed.routes.last?.socks5?.username, decomposed.routes.last?.socks5?.username, "Swift takes them for one string")
        (c, p) = try plan(composed, decomposed)
        untouched(c, p, ["p1"])
        // This Mac's item has no password in the keychain: the route keeps waiting, as before.
        (c, p) = try plan(withProxy(), withProxy(), held: [])
        untouched(c, p, ["p1"])
        XCTAssertEqual(p.setup.route("p1")?.keyless, true)
        // This Mac's route waits for its password itself: the backup's, with keys, brings its own, and this Mac's stays beside it.
        var waiting = withProxy()
        waiting.routes[waiting.routes.count - 1].keyless = true
        (c, p) = try plan(waiting, withProxy(), keys: true)
        untouched(c, p, ["p1"])
        XCTAssertEqual(p.setup.routes.filter { $0.socks5 != nil }.count, 2)
    }

    /// The preview judges the setup the restore makes, given the same passwords this Mac holds: with this Mac's password
    /// the proxy route runs in both, without it it waits in both.
    func testThePreviewSeesTheProxyTakeoverTheRestoreMakes() throws {
        let here = Setup(routes: [nl(), proxyRoute()], defaultRoute: "nl", apps: ["org.example.p": BLOCK])
        let backup = Setup(routes: [nl(), proxyRoute()], defaultRoute: "nl", apps: ["org.example.p": "p1"])
        let content = try Backup.read(Backup.export(backup, app: "1.2.0", created: .now, keys: false))
        for (held, waits) in [([Self.proxyItem], false), ([], true)] as [(Set<String>, Bool)] {
            let preview = Backup.plan(onto: here, from: content, keepPrevious: false, now: .now, held: held)
            let applied = Backup.waiting(Backup.plan(onto: here, from: content, keepPrevious: false, now: .now, held: held, judge: false).setup, for: [])
            XCTAssertEqual(preview.setup, applied)
            XCTAssertEqual(applied.route("p1")?.keyless, waits)
            XCTAssertEqual(preview.weakens, Backup.weakens(here, applied))
        }
    }

    func testRestoreSummaryNamesTheProxyWaitingForItsPassword() throws {
        let backup = Setup(routes: [nl(), proxyRoute(), proxyRoute("p2")], defaultRoute: "nl")
        let content = try Backup.read(Backup.export(backup, app: "1.2.0", created: .now, keys: false))
        let plan = Backup.plan(onto: Setup(), from: content, keepPrevious: false, now: .now, held: [])
        let notes = BackupTexts.restoreNotes(plan, accounts: [:], tunnelUp: false)
        XCTAssertEqual(notes.filter { $0.contains("Office proxy") && $0.contains("password") }.count, 1)
    }

    func testAPreviewOfAProxyDefaultNeverSaysItCannotConnect() throws {
        var proxy = proxyRoute()
        proxy.socks5?.host = "127.0.0.1"
        proxy.socks5?.proxyApp = "/usr/local/bin/microsocks"
        let backup = Setup(routes: [nl()], defaultRoute: "nl")
        let content = try Backup.read(Backup.export(backup, app: "1.2.0", created: .now, keys: false))
        let current = Setup(routes: [proxy], defaultRoute: proxy.id)
        let plan = Backup.plan(onto: current, from: content, keepPrevious: false, now: .now, held: [Self.proxyItem])
        XCTAssertFalse(plan.weakens.contains { $0.contains("The default route can't connect now") }, "\(plan.weakens)")
        XCTAssertNil(RestoreTraffic.losses(current, backup)?.defaultRoute)
        // Both actual and made-up patterns must keep the proxy program even when another key shares its saved choices.
        let patterns = RestoreTraffic.patterns(["/aaa", "/usr/local/bin/microsocks"])
        XCTAssertNil(RestoreTraffic.losses(current, backup, apps: patterns)?.defaultRoute)

        // If a proxy can't be modeled by the preview, explain the comparison without diagnosing its live status.
        proxy.socks5?.proxyApp = nil
        let unknown = Setup(routes: [proxy], defaultRoute: proxy.id)
        let notes = Backup.plan(onto: unknown, from: content, keepPrevious: false, now: .now, held: [Self.proxyItem]).weakens
        XCTAssertTrue(notes.contains { $0.contains("which this comparison counts as blocked") }, "\(notes)")
    }

    func testRestoringAVPNDefaultWarnsWhenTheLocalProxyCompanionIsAbsent() {
        var proxy = proxyRoute()
        let companion = "com.example.missing-proxy"
        proxy.socks5?.host = "127.0.0.1"
        proxy.socks5?.proxyApp = companion
        let current = Setup(routes: [proxy], defaultRoute: proxy.id, apps: [companion: proxy.id])
        let restored = Setup(routes: [nl()], defaultRoute: "nl")
        let warning = "The default route is a proxy route, which this comparison counts as blocked. After the restore its traffic goes out."
        XCTAssertTrue(Backup.weakens(current, restored, apps: [:]).contains(warning))
        XCTAssertFalse(Backup.weakens(current, restored, apps: RestoreTraffic.patterns([companion])).contains(warning))
        XCTAssertFalse(Backup.weakens(current, restored).contains(warning))
    }

    /// An app blocked here that the backup puts on a proxy route that will run is named: a route with its password in
    /// the backup, and one taking this Mac's.
    func testThePreviewNamesABlockedAppThatAWorkingProxyRouteCarries() throws {
        let unblocked = "1 app that is blocked now won't be."
        let backup = Setup(routes: [nl(), proxyRoute()], defaultRoute: "nl", apps: ["org.example.p": "p1"])
        let keyed = try Backup.read(Backup.export(backup, app: "1.2.0", created: .now, keys: true, passwords: [Self.proxyItem: Self.proxyPassword]))
        let blocking = Setup(routes: [nl()], defaultRoute: "nl", apps: ["org.example.p": BLOCK])
        XCTAssertTrue(Backup.plan(onto: blocking, from: keyed, keepPrevious: false, now: .now, held: []).weakens.contains(unblocked))
        let keyless = try Backup.read(Backup.export(backup, app: "1.2.0", created: .now, keys: false))
        let here = Setup(routes: [nl(), proxyRoute()], defaultRoute: "nl", apps: ["org.example.p": BLOCK])
        XCTAssertTrue(Backup.plan(onto: here, from: keyless, keepPrevious: false, now: .now, held: [Self.proxyItem]).weakens.contains(unblocked))
    }

    /// A proxy route that will still wait for its password carries nothing, so the preview names nothing for it.
    func testThePreviewNamesNothingForAProxyRouteThatStillWaits() throws {
        let backup = Setup(routes: [nl(), proxyRoute()], defaultRoute: "nl", apps: ["org.example.p": "p1"])
        let keyless = try Backup.read(Backup.export(backup, app: "1.2.0", created: .now, keys: false))
        let here = Setup(routes: [nl(), proxyRoute()], defaultRoute: "nl", apps: ["org.example.p": BLOCK])
        let plan = Backup.plan(onto: here, from: keyless, keepPrevious: false, now: .now, held: [])
        XCTAssertEqual(plan.setup.route("p1")?.keyless, true)
        XCTAssertFalse(plan.weakens.contains { $0.contains("1 app") })
    }

    /// A password the keychain refuses for a route that brings its own (not this Mac's) leaves that route waiting.
    func testARefusedPasswordOfAProxyRouteNotTakenOverLeavesItWaiting() throws {
        let content = try Backup.read(Backup.export(withProxy(), app: "1.2.0", created: .now, keys: true, passwords: [Self.proxyItem: Self.proxyPassword]))
        let item = try XCTUnwrap(content.passwords.keys.first)
        let plan = Backup.plan(onto: withProxy(), from: content, keepPrevious: false, now: .now, held: [], judge: false)
        XCTAssertEqual(plan.setup.route("p1")?.socks5?.item, item)
        let out = Backup.waiting(plan.setup, for: [item])
        XCTAssertEqual(out.route("p1")?.keyless, true)
        XCTAssertEqual(out.routes.filter { $0.socks5 == nil }, plan.setup.routes.filter { $0.socks5 == nil })
    }

    /// A proxy route of this Mac that really differs from the backup's under the same id is kept as a copy, with its own
    /// item; and a backup's route without keys never takes the item of a different proxy.
    func testAProxyRouteThatDiffersIsStillKeptAsACopy() throws {
        func proxyPlan(_ here: Setup, _ backup: Setup, keys: Bool) throws -> (Backup.Content, Backup.Plan) {
            let content = try Backup.read(Backup.export(backup, app: "1.2.0", created: .now, keys: keys, passwords: [Self.proxyItem: Self.proxyPassword]))
            return (content, Backup.plan(onto: here, from: content, keepPrevious: true, now: .now, held: [Self.proxyItem], judge: false))
        }
        for change in [{ (x: inout Socks5Profile) in x.port = 1081 }, { $0.host = "203.0.113.21" }, { $0.username = "you" }] {
            var here = withProxy()
            change(&here.routes[here.routes.count - 1].socks5!)
            let (content, plan) = try proxyPlan(here, withProxy(), keys: true)
            let proxies = plan.setup.routes.filter { $0.socks5 != nil }
            XCTAssertEqual(proxies.count, 2)
            XCTAssertEqual(proxies.first { $0.id == "p1" }?.socks5?.item, content.setup.route("p1")?.socks5?.item)
            let copy = try XCTUnwrap(proxies.first { $0.id != "p1" })
            XCTAssertEqual(copy.socks5, here.route("p1")?.socks5, "this Mac's own, with its own item")
            XCTAssertEqual(plan.setup.profiles.last?.apps["org.example.p"], copy.id)
            let (bare, keyless) = try proxyPlan(here, withProxy(), keys: false)
            XCTAssertEqual(keyless.setup.route("p1")?.keyless, true, "still waits for its own password")
            XCTAssertEqual(keyless.setup.route("p1")?.socks5?.item, bare.setup.route("p1")?.socks5?.item)
            XCTAssertEqual(keyless.setup.routes.filter { $0.socks5 != nil }.count, 2)
        }
        // A route of the backup on the same item but another server or login never takes this Mac's password.
        var backup = withProxy()
        var other = proxyRoute("p3"); other.socks5?.host = "203.0.113.21"
        backup.routes.append(other); backup.apps["org.example.r"] = "p3"
        let (content, plan) = try proxyPlan(withProxy(), backup, keys: false)
        XCTAssertEqual(plan.setup.route("p3")?.keyless, true)
        XCTAssertEqual(plan.setup.route("p3")?.socks5?.item, content.setup.route("p3")?.socks5?.item)
        XCTAssertNotEqual(plan.setup.route("p3")?.socks5?.item, Self.proxyItem)
    }

    /// A proxy route only the backup has keeps the new item the backup was read with, with keys or without.
    func testAProxyRouteOnlyInTheBackupKeepsItsNewItem() throws {
        var here = Setup(routes: [nl(), proxyRoute("p9")], defaultRoute: "nl", apps: ["org.example.p": "p9"])
        here.profileSalt = UUID().uuidString
        for keys in [true, false] {
            let content = try Backup.read(Backup.export(withProxy(), app: "1.2.0", created: .now, keys: keys, passwords: [Self.proxyItem: Self.proxyPassword]))
            let plan = Backup.plan(onto: here, from: content, keepPrevious: true, now: .now, held: [Self.proxyItem], judge: false)
            let item = try XCTUnwrap(content.setup.route("p1")?.socks5?.item)
            XCTAssertNotEqual(item, Self.proxyItem)
            XCTAssertEqual(plan.setup.route("p1")?.socks5?.item, item)
            XCTAssertEqual(plan.setup.route("p1")?.keyless, !keys)
            XCTAssertEqual(plan.setup.route("p9")?.socks5?.item, Self.proxyItem)
        }
    }

    /// The restore writes the backup's proxy passwords except where this Mac's item is kept.
    func testTheRestoreWritesOnlyThePasswordsItsRoutesUse() throws {
        let content = try Backup.read(Backup.export(withProxy(), app: "1.2.0", created: .now, keys: true, passwords: [Self.proxyItem: Self.proxyPassword]))
        XCTAssertEqual(Backup.passwords(content, onto: withProxy(), held: [Self.proxyItem]), [:])
        XCTAssertEqual(Backup.passwords(content, onto: withProxy(), held: []), content.passwords)
        XCTAssertEqual(Backup.passwords(content, onto: Setup(), held: [Self.proxyItem]), content.passwords)
        for held: Set<String> in [[Self.proxyItem], []] {
            let used = Set(Backup.plan(onto: withProxy(), from: content, keepPrevious: true, now: .now, held: held, judge: false).setup.routes.compactMap(\.socks5?.item))
            XCTAssertEqual(Set(Backup.passwords(content, onto: withProxy(), held: held).keys), used.intersection(content.passwords.keys))
        }
    }
}

extension BackupTests {
    func testARestoreSaysWhenNetbirdNeedsASignIn() {
        func said(_ setup: Setup) -> [String] {
            let plan = Backup.Plan(setup: setup, holds: Backup.Summary(setup), replaces: Backup.Summary(setup))
            return BackupTexts.restoreNotes(plan, accounts: [:], tunnelUp: false).filter { $0.contains("NetBird") }
        }
        var rules = Setup()
        rules.prefs.dnsRules = [.init(names: "a.example", server: "192.168.1.1", via: .netbird)]
        XCTAssertEqual(said(rules), ["What goes through NetBird is blocked until you sign in on this Mac.",
                                     "NetBird Local names rules need “Reach your NetBird network” turned on."])
        XCTAssertEqual(said(Setup(routes: [Route(id: "nb", nbExit: "exit-home")], defaultRoute: "nb")),
                       ["Routes through a NetBird exit have no internet until you sign in on this Mac."])
        XCTAssertEqual(said(Setup()), [])
    }

    func testRestoringNetbirdLocalNamesRulesSaysTheyNeedReach() {
        var setup = Setup(home: Home(nbManagementUrl: "https://example.org", nbPrivateKey: "fixture-device"))
        setup.prefs.dnsRules = [.init(names: "corp.example.org", server: "192.0.2.53", via: .netbird)]
        func notes(_ setup: Setup) -> [String] {
            let plan = Backup.Plan(setup: setup, holds: Backup.Summary(setup), replaces: Backup.Summary(setup))
            return BackupTexts.restoreNotes(plan, accounts: [:], tunnelUp: false).filter { $0.contains("NetBird") }
        }
        XCTAssertEqual(notes(setup), ["NetBird Local names rules need “Reach your NetBird network” turned on."])
        setup.home.netbird = true
        XCTAssertTrue(notes(setup).isEmpty)
    }
}
