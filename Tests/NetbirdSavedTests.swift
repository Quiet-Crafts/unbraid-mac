import CryptoKit
import XCTest

final class NetbirdSavedTests: XCTestCase {
    func testASetupThatUsesNetbirdIsHeldEvenWithAnOldStamp() throws {
        for json in [#"{"home":{"netbird":true}}"#, #"{"routes":[{"nbExit":"network-id"}]}"#,
                     #"{"version":11,"prefs":{"dnsRules":[{"names":"lab.example.org","server":"192.0.2.53","via":"nb"}]}}"#] {
            let data = Data(json.utf8)
            for gate in [false, true] {
                XCTAssertThrowsError(try reader(gate).decode(Setup.self, from: data)) {
                    XCTAssertEqual($0 as? Setup.Newer, .init(format: 13))
                }
            }
        }
    }

    func testFormat13HoldsUnknownDNSRulesInEverySavedSelection() throws {
        let rule = #"{"names":"lab.example.org","server":"192.0.2.53","via":"future"}"#
        let prefs = #"{"dnsRules":[\#(rule)]}"#
        let profile = #"{"name":"Work","defaultRoute":"DIRECT","apps":{},"prefs":\#(prefs)}"#
        let selection = #"{"name":"Work","defaultRoute":"DIRECT","apps":{}}"#
        let pending = #"""
        {"id":"00000000-0000-0000-0000-000000000001","target":"Work","when":0,"switched":\#(selection)}
        """#
        for fields in [#""prefs":\#(prefs)"#, #""profiles":[\#(profile)]"#,
                       #""profiles":[{"name":"Work","defaultRoute":"DIRECT","apps":{},"dnsRules":[\#(rule)]}]"#] +
                      ["beforePrefs", "switchedPrefs"].map({ #""pendingSwitch":\#(pending.dropLast()),"\#($0)":\#(prefs)}"# }) {
            let bytes = Data(#"{"version":13,\#(fields)}"#.utf8)
            XCTAssertThrowsError(try reader(true).decode(Setup.self, from: bytes), fields) {
                XCTAssertEqual($0 as? Setup.Newer, .init(format: 13), fields)
            }
        }
    }

    func testNamedNetbirdValuesAreRedacted() {
        let fields = ["nbSetupKey", "nbPrivateKey", "nbManagementUrl", "nbAccount", "nbExit", "nbName", "nbHost", "nbSignInHost", "nbSignInApp", "nbFilter", "nbSuffixAllowed", "setup_key", "management_url"]
        for field in fields {
            XCTAssertEqual(Redact.hiding("\(field): \"example value\""), "[hidden]")
        }
        XCTAssertEqual(Redact.hiding("nbName: example peer"), "[hidden]")
    }
}

extension NetbirdSavedTests {
    private var plain: Setup { Setup(routes: [Route(id: "nl", loc: Location(countryId: 153, countryCode: "NL", country: "Netherlands"))], defaultRoute: "nl") }
    private var signedIn: Home {
        Home(netbird: true, nbManagementUrl: "https://example.org", nbSetupKey: "fixture-enrolment-key", nbNew: true,
             nbPrivateKey: "fixture-device-key", nbBrowserSignIn: 123, nbSignInHost: "login.example.org",
             nbSignInApp: "org.example.browser", nbHost: "example-device", nbSuffixAllowed: "lab.example.org",
             nbDns: [.init(names: "lab.example.org", servers: [.init(addr: "192.0.2.53", tailnet: true, useWithExitNode: false)], applies: true)],
             nbRefused: true, nbFilter: "192.0.2.53")
    }
    private var exit: Route { Route(id: "nb", nbExit: "example-exit", nbName: "Example peer") }
    private var rule: DnsRule { DnsRule(names: "lab.example.org", server: "192.0.2.53", via: .netbird) }

    private func reader(_ supported: Bool, trusted: Bool = true) -> JSONDecoder {
        let decoder = Setup.localRulesDecoder(trusted: trusted)
        decoder.userInfo[Setup.readNetbird] = supported
        return decoder
    }

    private func export(_ setup: Setup, keys: Bool = false) -> Data {
        Backup.export(setup, app: "1.0", created: Date(timeIntervalSince1970: 0), keys: keys)
    }

    func testOnlyWhatAnOlderBuildWouldMisreadUsesFormat13() throws {
        var setup = plain
        setup.home = Home(nbManagementUrl: "https://example.org", nbHost: "example-device", nbSuffixAllowed: "lab.example.org")
        XCTAssertEqual(setup.format, plain.format)
        XCTAssertEqual(try reader(false).decode(Setup.self, from: Setup.trustedEncoder().encode(setup)), setup)
        let additions: [(inout Setup) -> Void] = [
            { $0.home.netbird = true }, { $0.home.nbSetupKey = "fixture-setup-key" }, { $0.home.nbPrivateKey = "fixture-device-key" },
            { $0.routes.append(self.exit) }, { $0.prefs.dnsRules = [self.rule] },
        ]
        for add in additions {
            var setup = plain
            add(&setup)
            XCTAssertEqual(setup.format, 13)
            for trusted in [false, true] {
                let data = try Setup.localRulesEncoder(trusted: trusted).encode(setup)
                XCTAssertEqual((try JSONSerialization.jsonObject(with: data) as? [String: Any])?["version"] as? Int, 13)
                XCTAssertThrowsError(try reader(false, trusted: trusted).decode(Setup.self, from: data)) {
                    XCTAssertEqual($0 as? Setup.Newer, .init(format: 13))
                }
                XCTAssertEqual(try reader(true, trusted: trusted).decode(Setup.self, from: data), setup)
            }
        }
    }

    func testFormat13KeepsAccountAndDNSWhileAnOlderReaderHoldsIt() throws {
        var setup = plain
        setup.home = signedIn
        setup.home.tsAccount = "abcd1234"
        setup.localTailscaleName = "example-tailscale-device"
        setup.profileSalt = "fixture-salt"
        setup.prefs.netbirdDns = false
        setup.prefs.dnsRules = [rule]

        var before = setup
        before.home = Home(tsAccount: setup.home.tsAccount)
        before.prefs.dnsRules = [DnsRule(names: rule.names, server: rule.server, via: .tailscale)]
        XCTAssertEqual(before.format, Setup.localAccountFormat)
        XCTAssertEqual(Setup.localAccountFormat, 12)
        XCTAssertEqual(Setup.netbirdFormat, Setup.localAccountFormat + 1)
        let encoder = Setup.trustedEncoder(includeProfileSalt: true)
        XCTAssertEqual(try reader(false).decode(Setup.self, from: encoder.encode(before)), before)
        let data = try encoder.encode(setup)
        XCTAssertEqual((try? Setup.trustedDecoder().decode(Setup.self, from: data)) != nil, Setup.netbirdSupported)
        XCTAssertThrowsError(try reader(false).decode(Setup.self, from: data)) {
            XCTAssertEqual($0 as? Setup.Newer, .init(format: 13))
        }
        let saved = try reader(true).decode(Setup.self, from: data)
        setup.home.nbSignInHost = nil; setup.home.nbSignInApp = nil
        XCTAssertEqual(saved, setup)
        XCTAssertEqual(saved.profileSalt, setup.profileSalt)
        XCTAssertEqual(saved.home.nbAccount, "76aa3022e4d79925ec8e36d2")
        XCTAssertTrue(saved.netbird)
        XCTAssertFalse(saved.prefs.netbirdDns)
    }

    func testAllowedDomainAndOtherLocalStateFollowTheirServer() throws {
        let home = signedIn
        XCTAssertEqual(home.nbServer(home.nbManagementUrl), home)
        let other = home.nbServer("https://other.example.org")
        XCTAssertNil(other.nbSuffixAllowed)
        XCTAssertNil(other.nbSetupKey)
        XCTAssertNil(other.nbPrivateKey)
        XCTAssertNil(other.nbFilter)
        XCTAssertNil(other.nbAccount)
        XCTAssertFalse(other.nbNew)
        XCTAssertFalse(other.nbRefused)
        XCTAssertEqual(other.nbHost, home.nbHost)
        XCTAssertEqual(home.withoutNetbird(), Home())
        let saved = try Setup.trustedEncoder().encode(Setup(routes: plain.routes, defaultRoute: "nl", home: home))
        XCTAssertEqual(try reader(true).decode(Setup.self, from: saved).home.nbSuffixAllowed, home.nbSuffixAllowed)
        XCTAssertNil(try reader(false).decode(Setup.self, from: Setup.trustedEncoder().encode(plain)).home.nbSuffixAllowed)
    }

    @MainActor
    func testFilterSelectionSurvivesSealingAndClearsWhenItsUseChanges() throws {
        var setup = plain
        setup.home = signedIn
        setup.prefs.filter = Filter(id: "own", value: "192.0.2.53", routes: true)
        setup = Store.edited(plain) { $0 = setup }
        XCTAssertEqual(setup.home.nbFilter, "192.0.2.53")
        let dir = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let key = SymmetricKey(size: .bits256)
        let vault = Sealed(dir: dir, key: { key })
        XCTAssertTrue(vault.write("setup.bin", try Setup.trustedEncoder().encode(setup)))
        let saved = try XCTUnwrap(vault.open("setup.bin"))
        XCTAssertEqual(try reader(true).decode(Setup.self, from: saved).home.nbFilter, setup.home.nbFilter)
        let suite = UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let held = Store(dir: dir, vault: vault, defaults: defaults)
        if Setup.netbirdSupported {
            XCTAssertNil(held.setupReadBlock)
            XCTAssertEqual(held.setup.home.nbFilter, setup.home.nbFilter)
        } else {
            XCTAssertEqual(held.setupReadBlock, .newer(format: 13))
            held.update { $0.prefs.lan.toggle() }
            XCTAssertEqual(try vault.open("setup.bin"), saved)
        }
        XCTAssertNil(Store.edited(setup) { $0.prefs.filter.value = "192.0.2.54" }.home.nbFilter)
        XCTAssertNil(Store.edited(setup) { $0.home.netbird = false }.home.nbFilter)
    }

    func testAProfileKeepsItsNetbirdRouteButThisMacKeepsItsOwnSignIn() throws {
        var setup = plain
        var privateHome = signedIn
        privateHome.nbManagementUrl = "https://management.example.org"
        privateHome.nbSuffixAllowed = "allowed.example.org"
        privateHome.nbFilter = "192.0.2.54"
        privateHome.nbDns = [.init(names: "reported.example.org",
                                   servers: [.init(addr: "192.0.2.55", tailnet: true, useWithExitNode: false)], applies: true)]
        setup.home = privateHome
        setup.home.tsSuffix = "lab.example.org"
        setup.routes += [exit, Route(id: "unnamed", nbExit: "network-id")]
        setup.routes[1].nbName = "Peer\u{202E}\n" + String(repeating: "x", count: 70)
        setup.profiles = [Profile(name: "Work", defaultRoute: exit.id)]
        setup.prefs.dnsRules = [rule]
        setup.prefs.netbirdDns = false
        XCTAssertFalse(Backup.hasSecrets(setup))
        XCTAssertEqual(exit.withoutSecrets(), exit)

        for keys in [false, true] {
            let bytes = export(setup, keys: keys)
            XCTAssertFalse(bytes.isEmpty)
            XCTAssertEqual((try? Backup.read(bytes)) != nil, Setup.netbirdSupported)
            XCTAssertThrowsError(try Backup.read(bytes, netbirdSupported: false)) {
                XCTAssertEqual($0 as? Backup.Failure, .newer)
                XCTAssertEqual(($0 as? Backup.Failure)?.message, "This backup was made by a newer unbraid. Update unbraid to restore it.")
            }
            let backup = try Backup.read(bytes, netbirdSupported: true)
            XCTAssertEqual(backup.setup.home, Home())
            XCTAssertTrue(backup.setup.servers.isEmpty)
            XCTAssertFalse(backup.setup.route(exit.id)?.keyless ?? true)
            XCTAssertEqual(backup.setup.route(exit.id)?.nbName, "Peer" + String(repeating: "x", count: 60))
            XCTAssertEqual(backup.setup.route("unnamed")?.nbName, "network-id")
            XCTAssertEqual(backup.setup.profiles.first?.defaultRoute, exit.id)
            XCTAssertEqual(backup.setup.prefs.dnsRules, [rule])
            XCTAssertFalse(backup.setup.prefs.netbirdDns)
            let text = String(decoding: bytes, as: UTF8.self)
            for value in Diagnostics.netbirdValues(Setup(home: privateHome)) { XCTAssertFalse(text.contains(value)) }

            var current = plain
            current.home = signedIn.nbServer("https://other.example.org")
            current.home.nbPrivateKey = "other-fixture-device-key"
            current.routes.append(Route(id: exit.id, nbExit: "own-network"))
            current.defaultRoute = exit.id
            for keep in [false, true] {
                let restored = Backup.restored(onto: current, from: backup, keepPrevious: keep, now: .now)
                XCTAssertEqual(restored.home, current.home)
                XCTAssertEqual(restored.profiles.first?.defaultRoute, exit.id)
                if keep {
                    let previous = restored.profiles.first { $0.name == Backup.previous }
                    XCTAssertEqual(restored.route(previous?.defaultRoute)?.nbExit, "own-network")
                }
            }
        }
    }

    func testBackupRefusesKeysAndDamagedNetbirdRoutes() throws {
        var setup = plain
        setup.routes.append(exit)
        let bytes = export(setup)
        let top = try XCTUnwrap(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
        let mac = try XCTUnwrap(top["mac"] as? [String: Any])
        func changed(_ change: (inout [String: Any]) -> Void) throws -> Data {
            var payload = mac, file = top
            change(&payload)
            file["mac"] = payload
            return try JSONSerialization.data(withJSONObject: file)
        }
        for name in ["nbSetupKey", "nbPrivateKey"] {
            XCTAssertThrowsError(try Backup.read(changed { $0["home"] = [name: "fixture-key"] }, netbirdSupported: true)) {
                XCTAssertEqual($0 as? Backup.Failure, .invalid("it holds a NetBird key"))
            }
        }
        XCTAssertThrowsError(try Backup.read(changed { $0["version"] = 8 }, netbirdSupported: true)) {
            XCTAssertEqual($0 as? Backup.Failure, .newer)
        }
        for route: Route in [Route(id: "nb", nbExit: " "), Route(id: "nb", nbExit: "peer\n"),
                             Route(id: "nb", nbExit: String(repeating: "x", count: 254)),
                             Route(id: "nb", tsExit: "100.64.0.1", nbExit: "example-exit"), Route(id: "nb", nbExit: "example-exit", keyless: true)] {
            setup.routes[1] = route
            XCTAssertThrowsError(try Backup.read(export(setup), netbirdSupported: true))
        }
    }

    func testExitKindsAndClashesAcrossProfiles() {
        var setup = plain
        setup.routes += [exit, Route(id: "nb2", nbExit: "other-exit"), Route(id: "ts", tsExit: "100.64.0.1")]
        setup.apps = ["org.example.reader": "nb", "org.example.writer": "ts"]
        XCTAssertEqual(setup.nbExit, exit.nbExit)
        XCTAssertEqual(setup.tsExit, "100.64.0.1")
        XCTAssertFalse(setup.netbird)
        XCTAssertNil(setup.newExitClash(plain))
        var changed = setup
        changed.profiles = [Profile(name: "Work", defaultRoute: "nb2", apps: ["org.example.reader": "nb"])]
        XCTAssertEqual(changed.newExitClash(setup), "NetBird")
        XCTAssertNil(changed.newExitClash(changed))
        var renamed = changed
        renamed.profiles[0].name = "Office"
        XCTAssertNil(renamed.newExitClash(changed))
        changed.routes[2].via = "nl"
        XCTAssertNil(changed.newExitClash(setup))
        changed.routes[2].via = nil
        changed.profiles = []
        changed.routes.append(Route(id: "ts2", tsExit: "100.64.0.2"))
        changed.testing = ["ts2"]
        XCTAssertEqual(changed.newExitClash(setup), "Tailscale")
        XCTAssertTrue(exit.imported && exit.meshExit)
        XCTAssertEqual(exit.code, "NB")
        XCTAssertEqual(exit.name, "Example peer")
        XCTAssertEqual(exit.source, "NetBird")
        XCTAssertFalse(exit.checksInternet)
        XCTAssertFalse(RouteHealth.offersInternetCheck(exit))
        XCTAssertEqual(Diagnostics.routeKind(exit), "netbird")
        setup.home = signedIn
        XCTAssertEqual(Diagnostics.homeKinds(setup), ["NetBird"])
        let values = Diagnostics.netbirdValues(setup)
        XCTAssertTrue(values.contains("example.org"))
        XCTAssertTrue(values.contains("Example peer"))
        for value in values {
            XCTAssertFalse(Diagnostics.clean("failed for " + value, values: values).contains(value))
        }
    }
}

extension NetbirdSavedTests {
    func testLegacySetupAndBackupBytesStayTheSame() throws {
        var plain = Setup()
        plain.prefs.testAllRoutes = false
        var full = Setup(routes: [
            Route(id: "a", loc: Location(countryId: 153, countryCode: "NL", country: "Netherlands"), hue: 3),
            Route(id: "b", tsExit: "100.64.0.1", tsName: "Example node", hue: 5),
        ], defaultRoute: "a")
        full.apps = ["org.example.reader": "b"]
        full.sites = ["example.org": "b"]
        full.profiles = [Profile(name: "Work", defaultRoute: "b", apps: ["org.example.writer": "a"])]
        full.home = Home(tailscale: true, tsAccount: "abcd1234", tsControlUrl: "https://example.org")
        full.localTailscaleName = "example-device"
        full.profileSalt = "example-salt"
        full.prefs.lan = false
        full.prefs.dnsRules = [DnsRule(names: "lab.example.org", server: "192.0.2.53", via: .wireGuard)]
        full.prefs.testAllRoutes = false

        let coder = Setup.trustedEncoder(includeProfileSalt: true)
        coder.outputFormatting = .sortedKeys
        for (name, setup) in [("plain", plain), ("full", full)] {
            let saved = Fixture.data("backup/n1-legacy/\(name)-setup.json")
            XCTAssertEqual(try coder.encode(setup), saved)
            XCTAssertEqual(try reader(false).decode(Setup.self, from: saved), setup)
            let file = Fixture.data("backup/n1-legacy/\(name)-backup.json")
            XCTAssertEqual(export(setup), file)
            for gate in [true, false] {
                let backup = try Backup.read(file, netbirdSupported: gate)
                XCTAssertEqual(backup.setup, Backup.contents(setup, keys: false))
                var local = plain
                local.home = signedIn
                for keep in [true, false] {
                    let restored = Backup.restored(onto: local, from: backup, keepPrevious: keep, now: .now)
                    XCTAssertEqual(restored.home, signedIn)
                    XCTAssertEqual(restored.apps, setup.apps)
                    XCTAssertEqual(restored.sites, setup.sites)
                    XCTAssertEqual(restored.profiles, setup.profiles)
                }
            }
        }
    }
}
