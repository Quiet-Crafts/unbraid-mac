import Foundation
import Synchronization
import XCTest

@MainActor
final class ProtonEndToEndTests: XCTestCase {
    func testOptOutRejectsOutsideLinksBeforeDirectoryWork() async throws {
        // Android ProtonLegacyTest.recoveryBlocksRevokedProtonAndItsViaExit.
        let row = Catalog.Entry(vpn: "wireguard", country: "Germany", serverName: "DE#2",
                                hostname: "vpn.example.com", wgpubkey: ProviderFixtures.key, ips: ["1.1.1.2"])
        let reads = ProtonCatalogueReads()
        let plan = ProtonPickerFixture(catalogue: .init(live: {
            reads.count.withLock { $0 += 1 }
            return [row]
        }, pinned: {
            reads.count.withLock { $0 += 1 }
            return .init([row], vpn: "wireguard")
        }))
        let imported = try plan.parseKey(["key": ProviderFixtures.conf(endpoint: "1.1.1.1:51999")])
        let on = try XCTUnwrap(ProtonCatalogueFlag.prepare(imported, existing: true))
        let off = try XCTUnwrap(ProtonCatalogueFlag.replacement(on, expecting: Running.fingerprint(on), on: false))
        let account = try XCTUnwrap(try plan.keyAccount(on).protonSessionID)
        let place = Location(provider: plan.id, countryCode: "DE")
        let outside = ProtonSetup.location(place, source: .thirdParty, account: account)
        let running = try await plan.connect(place, on, sourceSelectionEnabled: true)
        XCTAssertEqual(running.server.name, "DE#2")
        XCTAssertTrue(plan.trusts(running, on, sourceSelectionEnabled: true))
        let listed = try await plan.connect(outside, on, sourceSelectionEnabled: true)
        let entry = Route(id: "entry", loc: outside)
        // Mac imports retain the configured endpoint as an own server.
        let file = Route(id: "configured", wg: try WgConf.parse(ProviderFixtures.conf(endpoint: "1.1.1.1:51999"), name: "Configured server"))
        let via = Route(id: "via", wg: try WgConf.parse(ProviderFixtures.conf(endpoint: "192.0.2.11:51820"), name: "Via"), via: entry.id)
        let other = Route(id: "other", wg: try WgConf.parse(ProviderFixtures.conf(endpoint: "192.0.2.12:51820"), name: "Other"), via: file.id)
        let setup = Setup(routes: [entry, via, file, other], defaultRoute: via.id, apps: ["app.other": other.id])
        let before = try await LinkPicker.pick(setup, keep: [entry.id: listed], applied: setup,
            appliedAccounts: [plan.id: on], accounts: [plan.id: on], last: [:], offline: true) { _ in plan }
        XCTAssertEqual(Set(before.links.keys), [entry.id, via.id, file.id, other.id])

        reads.count.withLock { $0 = 0 }
        XCTAssertFalse(plan.trusts(running, off, sourceSelectionEnabled: true))
        let after = try await LinkPicker.pick(setup, keep: [entry.id: listed], applied: setup,
            appliedAccounts: [plan.id: on], accounts: [plan.id: off],
            last: [LinkPicker.cacheKey(entry, account: off): listed], offline: true) { _ in plan }
        XCTAssertEqual(Set(after.links.keys), [file.id, other.id])
        XCTAssertEqual(Set(after.blocked.keys), [entry.id, via.id])

        for location in [place, outside] {
            do {
                _ = try await plan.connect(location, off, sourceSelectionEnabled: true)
                XCTFail("An opted-out route must not use Gluetun")
            } catch let error as Unsupported {
                XCTAssertTrue(error.localizedDescription.contains("third-party Proton list is off"))
                XCTAssertTrue(error.localizedDescription.contains("WireGuard"))
            }
        }
        XCTAssertEqual(reads.count.withLock { $0 }, 0)
    }

    func testPaidSignInPinsAccountPeerAndCompilerEnforcesSource() async throws {
        let fixture = try ProtonOfflineFixture(free: false, exchange: .secondFactor, maxTier: 1)
        defer { fixture.cleanUp() }
        try await ProtonSetup.$pickerTestSetup.withValue(fixture.setup) {
            let catalogue = try await fixture.signIn(secondFactor: true)
            XCTAssertEqual(Set(catalogue.countries.map(\.code)), ["GB", "CH"])
            XCTAssertEqual(fixture.sourceText()?.title, "Proton's server list · Plus plan")
            XCTAssertNil(fixture.sourceText()?.browseAction)
            XCTAssertNil(fixture.setup.directory.catalogue(for: UUID()))

            let country = try XCTUnwrap(catalogue.countries.first { $0.code == "CH" })
            XCTAssertEqual(country.cities.map(\.name), ["Zurich"])
            let unscoped = Location(provider: fixture.plan.id, countryCode: country.code, country: country.name)
            let selected = ProtonSetup.location(unscoped, source: fixture.sourceText()?.source)
            let pickerPeer = try XCTUnwrap(catalogue.servers(for: selected, limit: 1).first)
            XCTAssertEqual(pickerPeer.name, "CH#11")
            XCTAssertEqual(pickerPeer.host, "paid.invalid")
            XCTAssertTrue(pickerPeer.publicKey == ProviderFixtures.key2)
            XCTAssertNil(pickerPeer.protonListRevision)
            var pinned = selected
            pinned.pinned = pickerPeer
            let saved = try JSONDecoder().decode(Location.self, from: JSONEncoder().encode(pinned))
            let expectedChoice = ProtonSourceIdentity.Saved(group: "protonDirect", source: .firstParty,
                                                            plan: .paid, account: fixture.account)
            XCTAssertEqual(saved.group, "protonDirect")
            XCTAssertEqual(saved.protonChoice, expectedChoice)
            XCTAssertEqual(saved.pinned?.protonChoice, expectedChoice)
            XCTAssertEqual(ProtonSourceIdentity.savedChoice(saved, account: fixture.account), expectedChoice)

            let link = try await fixture.link(saved)
            let (server, peer) = try ProviderFixtures.wg(link)
            XCTAssertEqual(server.protonListRevision, catalogue.revision)
            XCTAssertEqual(peer.endpoint, "192.0.2.11:51820")
            XCTAssertTrue(peer.publicKey == pickerPeer.publicKey)
            XCTAssertTrue(fixture.plan.trusts(link, fixture.blob, sourceSelectionEnabled: true))
            var input = fixture.compilerInput(saved, link: link)
            XCTAssertTrue(try Compiler.compileWithInstalledManifest(input).config.contains("192.0.2.11"))

            let old = try XCTUnwrap(try Setup.readWithLocalRules(Data(#"""
                {"version":8,"defaultRoute":"exit","routes":[{"id":"exit","loc":{"provider":"proton","countryCode":"CH","country":"Switzerland"}}]}
                """#.utf8), trusted: false).route("exit")?.loc)
            XCTAssertEqual(ProtonSourceText.routeWarning(location: old, selection: nil, accountSource: .firstParty,
                                                         current: nil, listing: nil),
                           "This route was made by an older version. Use Change Location… to pick its location again.")
            do {
                _ = try await fixture.link(old)
                XCTFail("An older named route must ask for a location again")
            } catch let error as Unsupported {
                XCTAssertEqual(error.errorDescription,
                               "This route was made by an older version. Open it, click Change Location and pick a location from Proton's list.")
            }

            let outside = ProtonSetup.location(unscoped, source: .thirdParty)
            input.setup.routes[0].loc = outside
            assertCompilerRefusesSource(input)
            do {
                _ = try await fixture.link(outside)
                XCTFail("A new account must not use the third-party list without consent")
            } catch let error as Unsupported {
                XCTAssertTrue(error.localizedDescription.contains("third-party Proton list is off"))
            }
            input.setup.routes[0].loc = saved
            XCTAssertEqual(ProtonSetup.location(unscoped, source: .firstParty).protonChoice, expectedChoice)

            try await fixture.signOut()
            XCTAssertNil(ProtonSetup.location(unscoped, source: .thirdParty).protonChoice)
            XCTAssertFalse(fixture.setup.directory.vouches(for: server))
            XCTAssertFalse(fixture.plan.trusts(link, fixture.blob, sourceSelectionEnabled: true))
            assertCompilerRefusesSource(input)
        }
        fixture.api.assertAllRequestsServed()
    }

    func testFreeSignInOnlyOffersTierZeroAndEndsItsSession() async throws {
        // An actual Free login and a paid login in the Free provider slot must both offer only tier zero.
        for maxTier in [0, 1] {
            let fixture = try ProtonOfflineFixture(free: true, exchange: .password, maxTier: maxTier)
            defer { fixture.cleanUp() }
            try await ProtonSetup.$pickerTestSetup.withValue(fixture.setup) {
                let catalogue = try await fixture.signIn()
                XCTAssertEqual(catalogue.authenticated.maxTier, maxTier)
                XCTAssertEqual(catalogue.countries.map(\.code), ["GB"])
                XCTAssertEqual(catalogue.countries.first?.cities.map(\.name), ["London"])
                XCTAssertEqual(fixture.sourceText()?.title, "Proton's server list · Free plan")
                let location = ProtonSetup.location(Location(provider: fixture.plan.id, countryCode: "GB"),
                                                    source: fixture.sourceText()?.source)
                XCTAssertEqual(location.protonChoice?.plan, .free)
                XCTAssertEqual(location.protonChoice?.account, fixture.account)
                let link = try await fixture.link(location)
                let (server, peer) = try ProviderFixtures.wg(link)
                XCTAssertEqual(server.host, "free.invalid")
                XCTAssertEqual(peer.endpoint, "192.0.2.10:51820")
                XCTAssertTrue(try Compiler.compile(fixture.compilerInput(location, link: link)).contains("192.0.2.10"))

                let paidOnly = ProtonSetup.location(Location(provider: fixture.plan.id, countryCode: "CH"), source: .firstParty)
                XCTAssertTrue(catalogue.servers(for: paidOnly, limit: 1).isEmpty)
                do {
                    _ = try await fixture.link(paidOnly)
                    XCTFail("The Free plan produced a link to a paid-only place")
                } catch is Unsupported {
                    // The provider found no server eligible for this account and location.
                }
                try await fixture.signOut()
                XCTAssertFalse(fixture.setup.directory.vouches(for: server))
            }
            fixture.api.assertAllRequestsServed()
        }
    }

    func testBadServerProofNeverCreatesSessionOrFetchesDirectory() async throws {
        let fixture = try ProtonOfflineFixture(free: false, exchange: .wrongProof, maxTier: 1)
        defer { fixture.cleanUp() }
        let flow = try fixture.beginSignIn()
        defer { flow.dismiss() }
        try await fixture.wait { !flow.isWorking }
        XCTAssertEqual(flow.state, .error(.unverifiedServer))
        XCTAssertTrue(flow.password.isEmpty)
        XCTAssertTrue(try fixture.store.load(for: fixture.account) == nil)
        XCTAssertNil(fixture.setup.directory.catalogue(for: fixture.account))
        XCTAssertNil(fixture.sourceText())
        fixture.api.assertAllRequestsServed()
    }

    func testRestoredSessionRefreshesOnlyAfter401AndKeepsRotationThroughFailedRetry() async throws {
        let fixture = try ProtonOfflineFixture(free: true, exchange: .expired, maxTier: 0)
        defer { fixture.cleanUp() }
        try fixture.saveRestoredSession()
        fixture.slot.failNextWrite.withLock { $0 = true }

        fixture.setup.start(for: fixture.account)
        try await fixture.wait { fixture.setup.status == .unavailable }
        XCTAssertTrue(try fixture.store.load(for: fixture.account)?.refresh == "fixture-refresh")
        XCTAssertNil(fixture.setup.catalogue)

        await fixture.setup.reload(for: fixture.account)
        XCTAssertEqual(fixture.setup.status, .unavailable)
        XCTAssertTrue(try fixture.store.load(for: fixture.account)?.refresh == "fixture-next-refresh")
        XCTAssertNil(fixture.setup.catalogue)

        await fixture.setup.reload(for: fixture.account)
        XCTAssertEqual(fixture.setup.catalogue?.authenticated.entries.first?.ipv4, "192.0.2.13")
        XCTAssertEqual(fixture.setup.status, .ready)
        try await fixture.signOut()
        fixture.api.assertAllRequestsServed()
    }

    func testRestoredSessionWithValidCredentialDoesNotRefresh() async throws {
        let fixture = try ProtonOfflineFixture(free: true, exchange: .restored, maxTier: 0)
        defer { fixture.cleanUp() }
        try fixture.saveRestoredSession()
        fixture.setup.start(for: fixture.account)
        try await fixture.wait { fixture.setup.status == .ready }
        XCTAssertTrue(try fixture.store.load(for: fixture.account)?.refresh == "fixture-refresh")
        try await fixture.signOut()
        fixture.api.assertAllRequestsServed()
    }

    private func assertCompilerRefusesSource(_ input: Compiler.Input, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertThrowsError(try Compiler.compile(input), file: file, line: line) { error in
            XCTAssertTrue(error.localizedDescription.contains("Proton can't verify its server source"), file: file, line: line)
        }
    }
}

private final class ProtonCatalogueReads: Sendable {
    let count = Mutex(0)
}

/// Gives the real picker the dormant source checks without activating the app's production switch.
private struct ProtonPickerFixture: ProtonPlan {
    let free = false
    let catalogue: Catalog.Source

    func trusts(_ link: Link, _ account: String) -> Bool {
        trusts(link, account, sourceSelectionEnabled: true)
    }
}

@MainActor
private struct ProtonOfflineFixture {
    let plan: any ProtonPlan
    let blob: String
    let account: UUID
    let api: ProtonOfflineAPI
    let store: ProtonSession
    let slot: ProtonOfflineSlot
    let setup: ProtonSetup

    init(free: Bool, exchange: ProtonOfflineAPI.Exchange, maxTier: Int) throws {
        let deniedList = Catalog.Source(live: { throw Fail("Unexpected third-party list request") },
                                        pinned: { throw Fail("Unexpected third-party snapshot") })
        let plan: any ProtonPlan = free ? ProtonFree(catalogue: deniedList) : Proton(catalogue: deniedList)
        self.plan = plan
        let imported = try plan.parseKey(["key": ProviderFixtures.priv])
        blob = try XCTUnwrap(ProtonCatalogueFlag.prepare(imported, existing: false))
        account = try XCTUnwrap(try plan.keyAccount(blob).protonSessionID)
        let api = ProtonOfflineAPI(exchange: exchange, maxTier: maxTier)
        self.api = api
        let slot = ProtonOfflineSlot()
        self.slot = slot
        store = ProtonSession(storage: .init(read: { slot.data.withLock { $0 } },
                                             write: { try slot.write($0) },
                                             remove: { slot.data.withLock { $0 = nil } }))
        let proof = ProtonProof.provider { version, username, password, salt, modulus, ephemeral in
            XCTAssertEqual(version, 4)
            XCTAssertTrue(username == "fixture-user")
            XCTAssertTrue(salt == "fixture-salt" && modulus == "fixture-modulus" && ephemeral == "fixture-ephemeral")
            let bytes = UnsafeRawBufferPointer(start: password.bytes, count: password.length)
            XCTAssertTrue(bytes.elementsEqual("fixture-password".utf8))
            return "YQ==\nYg==\nYw=="
        }
        let auth = ProtonAuth(transport: api.transport(), proof: proof)
        setup = ProtonSetup(enabled: true, plan: plan, auth: auth, store: store, directory: plan.directory)
    }

    func saveRestoredSession() throws {
        try store.save(.init(uid: "fixture-uid", access: "fixture-authorized", refresh: "fixture-refresh"),
                       for: account)
    }

    func beginSignIn() throws -> ProtonSignInFlow {
        let flow = try XCTUnwrap(setup.signIn(for: account, stillCurrent: { true }))
        flow.start()
        flow.username = " fixture-user "
        flow.password = "fixture-password"
        flow.submitPassword()
        XCTAssertTrue(flow.password.isEmpty)
        return flow
    }

    func signIn(secondFactor: Bool = false) async throws -> ProtonCatalogue {
        let flow = try beginSignIn()
        defer { flow.dismiss() }
        if secondFactor {
            try await wait { flow.isAwaitingCode || !flow.isWorking }
            XCTAssertEqual(flow.state, .code(nil))
            XCTAssertTrue(try store.load(for: account) == nil)
            XCTAssertNil(setup.directory.catalogue(for: account))
            flow.setCode("12345")
            XCTAssertFalse(flow.canVerify)
            flow.setCode("123456")
            XCTAssertTrue(flow.canVerify)
            flow.submitCode()
        }
        try await wait { !flow.isWorking }
        XCTAssertEqual(flow.state, .signed)
        XCTAssertTrue(flow.username.isEmpty && flow.password.isEmpty && flow.code.isEmpty)
        XCTAssertEqual(setup.status, .ready)
        let credential = try store.load(for: account)
        XCTAssertTrue(credential?.isStorable == true)
        XCTAssertTrue(credential?.access == "fixture-authorized")
        let catalogue = try XCTUnwrap(setup.directory.catalogue(for: account))
        XCTAssertEqual(catalogue.revision, setup.catalogue?.revision)
        XCTAssertEqual(catalogue.authenticated.scope.account, account)
        return catalogue
    }

    func sourceText() -> ProtonSourceText? {
        setup.sourceText(thirdParty: ProtonCatalogueFlag.enabled(blob))
    }

    func link(_ location: Location) async throws -> Link {
        try await plan.connect(location, blob, sourceSelectionEnabled: true)
    }

    func compilerInput(_ location: Location, link: Link) -> Compiler.Input {
        let route = Route(id: "exit", loc: location)
        return Compiler.Input(setup: Setup(routes: [route], defaultRoute: route.id), links: [route.id: link], apps: [:],
                              selfPattern: Compiler.pattern(forPath: Bundle.main.bundlePath), tsSuffix: nil,
                              protonSourceSelectionEnabled: true)
    }

    func signOut() async throws {
        // Full provider sign-out calls both. The Settings action for disconnecting just the list calls only disconnect.
        setup.clearChoiceAccount()
        try await setup.disconnect(for: account)
        XCTAssertTrue(try store.load(for: account) == nil)
        XCTAssertNil(setup.catalogue)
        XCTAssertNil(setup.directory.catalogue(for: account))
        XCTAssertNil(sourceText())
        XCTAssertEqual(setup.status, .idle)
    }

    func wait(until done: () -> Bool) async throws {
        let deadline = ContinuousClock.now + .seconds(5)
        while !done() {
            guard ContinuousClock.now < deadline else { throw Fail("The fake Proton exchange did not reach the expected state") }
            try await Task.sleep(for: .milliseconds(10))
        }
    }

    func cleanUp() {
        setup.directory.clear(for: account)
        api.unregister()
    }
}

private final class ProtonOfflineSlot: Sendable {
    let data = Mutex<Data?>(nil)
    let failNextWrite = Mutex(false)

    func write(_ value: Data) throws {
        let fail = failNextWrite.withLock { flag in
            defer { flag = false }
            return flag
        }
        if fail { throw CocoaError(.fileWriteNoPermission) }
        data.withLock { $0 = value }
    }
}

/// The session intercepts every URL. A request outside the Proton origin or out of sequence fails locally.
private final class ProtonOfflineAPI: Sendable {
    enum Exchange { case password, secondFactor, wrongProof, restored, expired }

    private struct Step: Sendable {
        let target: String
        let method: String
        let bearer: String?
        let fields: [String: String]
        let status: Int
        let reply: String

        init(_ target: String, _ method: String, bearer: String? = nil, fields: [String: String] = [:],
             status: Int = 200, reply: String) {
            self.target = target
            self.method = method
            self.bearer = bearer
            self.fields = fields
            self.status = status
            self.reply = reply
        }
    }

    private static let sessions = Mutex<[String: ProtonOfflineAPI]>([:])
    private let version = UUID().uuidString
    private let steps: Mutex<ArraySlice<Step>>

    init(exchange: Exchange, maxTier: Int) {
        let secondFactor = exchange == .secondFactor
        let proof = exchange == .wrongProof ? "ZA==" : "Yw=="
        let authorization = secondFactor ? "fixture-pending" : "fixture-authorized"
        let scope = secondFactor ? #""Scopes":["twofactor"],"2FA":{"Enabled":1}"# : #""Scope":"vpn""#
        var script: [Step] = [
            .init("/auth/info", "POST", fields: ["Username": "fixture-user"], reply: #"""
                {"Code":1000,"Version":4,"Username":"fixture-user","Salt":"fixture-salt","Modulus":"fixture-modulus","ServerEphemeral":"fixture-ephemeral","SRPSession":"fixture-srp-session"}
                """#),
            .init("/auth", "POST", fields: ["Username": "fixture-user", "ClientEphemeral": "YQ==",
                                          "ClientProof": "Yg==", "SRPSession": "fixture-srp-session"], reply: """
                {"Code":1000,"ServerProof":"\(proof)","UID":"fixture-uid","AccessToken":"\(authorization)","RefreshToken":"fixture-refresh",\(scope)}
                """)
        ]
        if secondFactor {
            script.append(.init("/auth/2fa", "POST", bearer: "fixture-pending", fields: ["TwoFactorCode": "123456"],
                                reply: #"{"Code":1000,"UID":"fixture-uid","AccessToken":"fixture-authorized","RefreshToken":"fixture-refresh","Scope":"vpn"}"#))
        }
        let plan = "{\"Code\":1000,\"VPN\":{\"MaxTier\":\(maxTier)}}"
        func directory(bearer: String, freeAddress: String = "192.0.2.10") -> [Step] {
            [.init("/vpn/v2", "GET", bearer: bearer, reply: plan),
             .init("/vpn/v1/logicals?WithIpV6=1", "GET", bearer: bearer, reply: Self.logicals(freeAddress: freeAddress))]
        }
        if exchange == .expired {
            script = [
                .init("/vpn/v2", "GET", bearer: "fixture-authorized", status: 401, reply: #"{"Code":401}"#),
                .init("/auth/v4/refresh", "POST", bearer: "fixture-authorized",
                      fields: ["UID": "fixture-uid", "RefreshToken": "fixture-refresh", "ResponseType": "token",
                               "GrantType": "refresh_token", "RedirectURI": "https://vpn-api.proton.me"], reply: #"""
                      {"Code":1000,"UID":"fixture-uid","AccessToken":"fixture-rotated","RefreshToken":"fixture-next-refresh","Scopes":["vpn"]}
                      """#),
                .init("/vpn/v2", "GET", bearer: "fixture-rotated", reply: plan),
                .init("/vpn/v1/logicals?WithIpV6=1", "GET", bearer: "fixture-rotated", status: 502, reply: #"{"Code":502}"#)
            ] + directory(bearer: "fixture-rotated", freeAddress: "192.0.2.13") + [
                .init("/auth/v4", "DELETE", bearer: "fixture-rotated", reply: #"{"Code":1000}"#)
            ]
        } else if exchange != .wrongProof {
            if exchange == .restored { script = [] }
            script += directory(bearer: "fixture-authorized") + [
                .init("/auth/v4", "DELETE", bearer: "fixture-authorized", reply: #"{"Code":1000}"#)
            ]
        }
        steps = Mutex(script[...])
        Self.sessions.withLock { $0["external-vpn-unbraid@" + version] = self }
    }

    func transport() -> ProtonAuth.Transport {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [Stub.self]
        return ProtonAuth.urlSessionTransport(configuration: configuration, version: version)
    }

    func unregister() {
        Self.sessions.withLock { $0["external-vpn-unbraid@" + version] = nil }
    }

    func assertAllRequestsServed(file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(steps.withLock { $0.map(\.target) }, [], file: file, line: line)
    }

    private static func logicals(freeAddress: String) -> String {
        """
        {"Code":1000,"LogicalServers":[
          {"ID":"l-GB#10","Name":"GB#10","Load":12,"Features":0,"ExitCountry":"GB","City":"London","Tier":0,"Status":1,"Servers":[{"ID":"s-free","Name":"free","Status":1,"Domain":"free.invalid","EntryIP":"\(freeAddress)","ExitIP":"\(freeAddress)","X25519PublicKey":"\(ProviderFixtures.key)"}]},
          {"ID":"l-CH#11","Name":"CH#11","Load":12,"Features":0,"ExitCountry":"CH","City":"Zurich","Tier":1,"Status":1,"Servers":[{"ID":"s-paid","Name":"paid","Status":1,"Domain":"paid.invalid","EntryIP":"192.0.2.11","ExitIP":"192.0.2.11","X25519PublicKey":"\(ProviderFixtures.key2)"}]},
          {"ID":"l-JP#12","Name":"JP#12","Load":12,"Features":0,"ExitCountry":"JP","City":"Tokyo","Tier":2,"Status":1,"Servers":[{"ID":"s-higher-tier","Name":"higher-tier","Status":1,"Domain":"higher-tier.invalid","EntryIP":"192.0.2.12","ExitIP":"192.0.2.12","X25519PublicKey":"\(ProviderFixtures.key)"}]}
        ]}
        """
    }

    private final class Stub: URLProtocol, @unchecked Sendable {
        override class func canInit(with request: URLRequest) -> Bool { true }
        override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
        override func stopLoading() {}

        override func startLoading() {
            guard let url = request.url, url.scheme == "https", url.host == "vpn-api.proton.me", let client,
                  let appVersion = request.value(forHTTPHeaderField: "x-pm-appversion"),
                  let script = ProtonOfflineAPI.sessions.withLock({ $0[appVersion] }),
                  let step = script.steps.withLock({ $0.popFirst() }) else {
                XCTFail("Unexpected request or missing offline Proton script")
                client?.urlProtocol(self, didFailWithError: URLError(.unsupportedURL))
                return
            }
            let target = url.path + (url.query.map { "?" + $0 } ?? "")
            let body = requestBody()
            var fields: [String: String]? = if let body, !body.isEmpty {
                try? JSONDecoder().decode([String: String].self, from: body)
            } else {
                [:]
            }
            if step.target == "/auth/v4/refresh" {
                guard let state = fields?.removeValue(forKey: "State"), UUID(uuidString: state) != nil else {
                    XCTFail("The offline refresh request must include a UUID state")
                    client.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
                    return
                }
            }
            guard target == step.target, request.httpMethod == step.method,
                  request.value(forHTTPHeaderField: "Authorization") == step.bearer.map({ "Bearer " + $0 }),
                  request.value(forHTTPHeaderField: "x-pm-uid") == step.bearer.map({ _ in "fixture-uid" }),
                  fields == step.fields else {
                XCTFail("Unexpected method, path, headers or body at offline Proton step \(step.target)")
                client.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
                return
            }
            let response = HTTPURLResponse(url: url, statusCode: step.status, httpVersion: nil,
                                           headerFields: ["Content-Type": "application/json"])!
            client.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            if !step.reply.isEmpty { client.urlProtocol(self, didLoad: Data(step.reply.utf8)) }
            client.urlProtocolDidFinishLoading(self)
        }

        private func requestBody() -> Data? {
            if let body = request.httpBody { return body }
            guard let stream = request.httpBodyStream else { return nil }
            stream.open()
            defer { stream.close() }
            var body = Data()
            var buffer = [UInt8](repeating: 0, count: 1024)
            while true {
                let count = stream.read(&buffer, maxLength: buffer.count)
                guard count >= 0 else { return nil }
                if count == 0 { return body }
                body.append(contentsOf: buffer.prefix(count))
            }
        }
    }
}
