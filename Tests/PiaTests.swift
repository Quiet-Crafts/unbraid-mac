import XCTest

private func D(_ s: String) -> Data { Data(s.utf8) }
private func thrown(_ f: () throws -> some Any) -> Error? { do { _ = try f(); return nil } catch { return error } }

final class PiaTests: XCTestCase {
    private let list = Fixture.data("pia_servers_v6.txt")

    func testSignOutClearsTokensAndRejectsAnInFlightRefresh() async throws {
        let a = Pia.Account(username: "signout-test", password: "pw", token: "old", tokenTime: 0, privateKey: "k", publicKey: "p")
        let blob = JSON.encode(a)
        var provider = Pia()
        provider.tokenRequest = { _, _ in "new" }
        let initial = try await Pia.token(a, force: true, fetch: { _, _ in "initial" })
        XCTAssertEqual(initial, "initial")
        let gate = RefreshGate()
        let pending = Task { try await Pia.token(a, force: true, fetch: { _, _ in await gate.wait(); return "stale" }) }
        await gate.started()
        let signedOut = await provider.signOut(blob)
        XCTAssertTrue(signedOut)
        let signedIn = try await provider.signIn(["username": a.username, "password": a.password])
        XCTAssertEqual(try Pia.account(signedIn).token, "new")
        await gate.release()
        _ = try await pending.value
        let cached = try await Pia.token(a, fetch: { _, _ in "unexpected" })
        XCTAssertEqual(cached, "new")
        let signedOutAgain = await provider.signOut(blob)
        XCTAssertTrue(signedOutAgain)
        let afterSecondSignOut = try await Pia.token(a, fetch: { _, _ in "again" })
        XCTAssertEqual(afterSecondSignOut, "again")
        _ = await provider.signOut(blob)
    }

    func testInvalidServersDoNotConsumeRegistrationTries() {
        let servers = [Pia.Wg(ip: "127.0.0.1", cn: "bad"), Pia.Wg(ip: "1.1.1.1", cn: "bad/name"),
                       Pia.Wg(ip: "8.8.8.8", cn: "one"), Pia.Wg(ip: "1.1.1.1", cn: "two"),
                       Pia.Wg(ip: "9.9.9.9", cn: "three"), Pia.Wg(ip: "8.8.4.4", cn: "four")]
        XCTAssertEqual(Pia.targets(servers).map(\.cn), ["one", "two", "three"])
    }

    func testServerListWithSignatureTailParses() throws {
        XCTAssertTrue(Fixture.text("pia_servers_v6.txt").drop { $0 != "\n" }.dropFirst().hasPrefix("\n"))
        let rs = try Pia.parseRegions(list)
        XCTAssertEqual(rs.map(\.id), ["us_denver", "nl_amsterdam", "nl_netherlands-so", "dz", "de_berlin", "de-frankfurt", "uk", "uk_manchester"])
        let denver = try XCTUnwrap(rs.first { $0.id == "us_denver" })
        XCTAssertEqual(denver.servers.wg.map(\.cn), ["denver425", "denver429", "denver431"])
        XCTAssertEqual(denver.servers.wg.first?.ip, "181.41.206.151")
        XCTAssertTrue(denver.country == "US" && !denver.geo && !denver.portForward)
        XCTAssertTrue(try XCTUnwrap(rs.first { $0.id == "dz" }).geo)
    }

    func testRegionsWithoutWireguardOrOfflineAreSkipped() throws {
        let body = #"{"regions":[{"id":"a","name":"A","country":"NL","servers":{"meta":[{"ip":"1.1.1.1","cn":"x"}]}},"#
            + #"{"id":"b","name":"B","country":"NL","offline":true,"servers":{"wg":[{"ip":"1.1.1.2","cn":"y"}]}},"#
            + #"{"id":"c","name":"C","country":"NL","servers":{"wg":[{"ip":"1.1.1.3","cn":"z"}]}}]}"# + "\n\nc2ln"
        XCTAssertEqual(try Pia.parseRegions(D(body)).map(\.id), ["c"])
    }

    func testAnOfflineFlagOfTheWrongTypeMeansOffline() throws {
        let body = #"{"regions":[{"id":"a","name":"A","country":"NL","offline":"false","servers":{"wg":[{"ip":"1.1.1.1","cn":"x"}]}},"#
            + #"{"id":"b","name":"B","country":"NL","offline":1,"servers":{"wg":[{"ip":"1.1.1.2","cn":"y"}]}},"#
            + #"{"id":"c","name":"C","country":"NL","offline":null,"servers":{"wg":[{"ip":"1.1.1.3","cn":"z"}]}},"#
            + #"{"id":"d","name":"D","country":"NL","offline":false,"servers":{"wg":[{"ip":"1.1.1.4","cn":"w"}]}}]}"#
        XCTAssertEqual(try Pia.parseRegions(D(body)).map(\.id), ["c", "d"])
    }

    func testRegionWithALongCountryIsDroppedNotACrash() throws {
        let body = #"{"regions":[{"id":"a","name":"A","country":"NETHERLANDS","servers":{"wg":[{"ip":"1.1.1.1","cn":"x"}]}},"#
            + #"{"id":"b","name":"B","country":"","servers":{"wg":[{"ip":"1.1.1.2","cn":"y"}]}},"#
            + #"{"id":"c","name":"C","country":"nl","servers":{"wg":[{"ip":"1.1.1.3","cn":"z"}]}}]}"# + "\n\nc2ln"
        let rs = try Pia.parseRegions(D(body))
        XCTAssertEqual(rs.map(\.id), ["c"])
        XCTAssertEqual(Pia.countries(rs).map(\.code), ["NL"])
    }

    func testGarbageListIsAnError() {
        XCTAssertNotNil(thrown { try Pia.parseRegions(D("<html>nope</html>")) })
    }

    func testCountriesAndCities() throws {
        let cs = Pia.countries(try Pia.parseRegions(list))
        XCTAssertEqual(cs.map(\.name), ["Algeria", "Germany", "Netherlands", "United Kingdom", "United States"])
        let de = try XCTUnwrap(cs.first { $0.code == "DE" })
        XCTAssertEqual(de.cities.map(\.name), ["Berlin", "Frankfurt"])
        XCTAssertEqual(de.cities.map(\.key), ["de_berlin", "de-frankfurt"])
        XCTAssertEqual(de.serverCount, 4)
        let nl = try XCTUnwrap(cs.first { $0.code == "NL" })
        XCTAssertEqual(nl.cities.map(\.name), ["Netherlands", "Netherlands Streaming Optimized"])
        // Ids come from the region id, so they survive PIA adding or dropping regions.
        XCTAssertEqual(nl.cities.map { stableId($0.key!) }, nl.cities.map(\.id))
        XCTAssertEqual(Set(nl.cities.map(\.id)).count, 2)
        XCTAssertEqual(Set(cs.map(\.id)).count, cs.count)
    }

    func testAddKeyResponseParses() throws {
        let k = try Pia.parseAddKey(Fixture.data("pia_addkey.json"))
        XCTAssertEqual(k.serverKey, "eo8n2+EwTSaTW8R/q9uJ813QuBY8uaF+vccoM5WNDEs=")
        XCTAssertEqual(k.serverPort, 1337)
        XCTAssertEqual(k.peerIp, "10.30.128.2")
        XCTAssertEqual(k.dns, ["10.0.0.243", "10.0.0.242"])
    }

    func testAddKeySkipsUnusableResolverBeforePrivateIPv4() throws {
        let reply = #"{"status":"OK","server_key":"eo8n2+EwTSaTW8R/q9uJ813QuBY8uaF+vccoM5WNDEs=","server_port":1337,"peer_ip":"10.30.128.2","dns_servers":["bad.example","0.0.0.0","10.0.0.243"]}"#
        let key = try Pia.parseAddKey(D(reply))
        XCTAssertEqual(key.dns, ["10.0.0.243"])
    }

    func testUnusableFirstResolverTriesTheNextServer() async throws {
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        let account = Pia.Account(username: "resolver-retry", password: "pw", token: "token", tokenTime: now, privateKey: "k", publicKey: "p")
        let regions = try Pia.parseRegions(list)
        var p = Pia()
        p.catalogue = { regions }
        p.tokenRequest = { _, _ in throw Fail("resolver failure must not refresh the token") }
        p.addKeyRequest = { server, _, _ in
            let reply = #"{"status":"OK","server_key":"eo8n2+EwTSaTW8R/q9uJ813QuBY8uaF+vccoM5WNDEs=","server_port":1337,"peer_ip":"10.30.128.2","dns_servers":\#(server.cn == "denver425" ? #"[" ","bad.example","2001:db8::1"]"# : #"[" "," 10.0.0.242 ","bad.example"]"#)}"#
            return try Pia.parseAddKey(D(reply))
        }
        let link = try await p.connect(Location(provider: "pia", region: "us_denver"), JSON.encode(account))
        guard case .wg(let server, let peer, _, _) = link else { return XCTFail("expected WireGuard") }
        XCTAssertEqual(server.host, "denver429")
        XCTAssertEqual(peer.dns, ["10.0.0.242"])
    }

    func testPinnedServerUsesFirstUsableIPv4Resolver() async throws {
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        let account = Pia.Account(username: "pinned-resolver", password: "pw", token: "token", tokenTime: now, privateKey: "k", publicKey: "p")
        let regions = try Pia.parseRegions(list)
        var p = Pia()
        p.catalogue = { regions }
        p.addKeyRequest = { server, _, _ in
            XCTAssertEqual(server.cn, "denver425")
            return try Pia.parseAddKey(D(#"{"status":"OK","server_key":"eo8n2+EwTSaTW8R/q9uJ813QuBY8uaF+vccoM5WNDEs=","server_port":1337,"peer_ip":"10.30.128.2","dns_servers":["bad.example"," 10.0.0.243 ","2001:db8::1","10.0.0.242"]}"#))
        }
        let loc = Location(provider: "pia", region: "us_denver")
        let servers = try await p.servers(loc, JSON.encode(account), limit: 3)
        var pinned = loc
        pinned.pinned = try XCTUnwrap(servers.first { $0.host == "denver425" })
        let link = try await p.connect(pinned, JSON.encode(account))
        guard case .wg(let server, let peer, _, _) = link else { return XCTFail("expected WireGuard") }
        XCTAssertEqual(server.host, "denver425")
        XCTAssertEqual(peer.dns, ["10.0.0.243", "10.0.0.242"])
    }

    func testAddKeyErrors() {
        let refused = thrown { try Pia.parseAddKey(D(#"{"status":"ERROR","message":"Login failed!"}"#)) }
        XCTAssertNotNil(refused)
        XCTAssertFalse(refused?.localizedDescription.contains("Login failed!") ?? true)
        XCTAssertNotNil(thrown { try Pia.parseAddKey(D(#"{"status":"OK"}"#)) })
        XCTAssertNotNil(thrown { try Pia.parseAddKey(D("not json")) })
        let ok = #""status":"OK","server_key":"eo8n2+EwTSaTW8R/q9uJ813QuBY8uaF+vccoM5WNDEs=","#
        XCTAssertNotNil(thrown { try Pia.parseAddKey(D("{" + ok + #""server_port":0,"peer_ip":"10.1.2.3"}"#)) })
        XCTAssertNotNil(thrown { try Pia.parseAddKey(D("{" + ok + #""server_port":1337,"peer_ip":"10.1.2.3/32\n"}"#)) })
        // The server's key and resolvers go into the configuration: only a WireGuard key, only IPv4 addresses.
        XCTAssertNotNil(thrown { try Pia.parseAddKey(D(#"{"status":"OK","server_key":"not-a-key","server_port":1337,"peer_ip":"10.1.2.3"}"#)) })
        let k = try? Pia.parseAddKey(D("{" + ok + #""server_port":1337,"peer_ip":"10.1.2.3","dns_servers":["10.0.0.243","dns.example","10.0.0.242/32"]}"#))
        XCTAssertEqual(k?.dns, ["10.0.0.243"])
    }

    func testCaLoadsAsCertificate() throws {
        let summary = SecCertificateCopySubjectSummary(try Pia.caCertificate()) as String?
        XCTAssertTrue(summary?.contains("Private Internet Access") == true)
    }

    /// PIA no longer accepts the token (a 401, as `Http` answers a refused credential), the forced refresh works, and
    /// the retry then fails for another reason: the device limit, an outage. The **retry's** error must surface — a
    /// refused token that the refresh fixed is not a refusal of the account, and `Connection.acceptPick` latches
    /// `refusedAccounts` on `AuthError` alone, which would block every PIA route until a sign-in that cannot help.
    func testARefreshedAttemptThatFailsIsNotARefusal() async throws {
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        let a = Pia.Account(username: "retry-fails", password: "pw", token: "stale", tokenTime: now, privateKey: "k", publicKey: "p")
        let asked = CallLog()
        var p = Pia()
        p.catalogue = { [] }
        p.tokenRequest = { _, _ in "fresh" }
        p.addKeyRequest = { _, token, _ in
            await asked.add(token)
            guard token == "fresh" else { throw AuthError("Sign-in was refused") }
            return try Pia.parseAddKey(D(#"{"status":"ERROR","message":"RATELIMIT"}"#))
        }
        let loc = Location(provider: "pia", pinned: Server(name: "amsterdam", host: "nl1", ip: "1.1.1.1", publicKey: "", load: 0))
        do {
            _ = try await p.connect(loc, JSON.encode(a))
            XCTFail("connected while PIA refused the token")
        } catch {
            XCTAssertFalse(error is AuthError, "the retry's own failure became a refusal: every PIA route stays blocked")
            XCTAssertEqual(error.localizedDescription, "PIA refused the key")
        }
        let tokens = await asked.tokens
        XCTAssertEqual(tokens, ["stale", "fresh"], "one addKey, one forced refresh, one retry")
    }

    /// The refreshed attempt is itself refused: that is a refusal of the account, and it still reads as one, so the
    /// user is told to sign in again instead of the route being retried for ever.
    func testARefreshedAttemptThatIsRefusedStaysARefusal() async throws {
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        let a = Pia.Account(username: "retry-refused", password: "pw", token: "stale", tokenTime: now, privateKey: "k", publicKey: "p")
        var p = Pia()
        p.catalogue = { [] }
        p.tokenRequest = { _, _ in "fresh" }
        p.addKeyRequest = { _, token, _ in
            guard token == "fresh" else { throw AuthError("Sign-in was refused") }
            throw AuthError("PIA refused that username or password")
        }
        let loc = Location(provider: "pia", pinned: Server(name: "amsterdam", host: "nl1", ip: "1.1.1.1", publicKey: "", load: 0))
        do {
            _ = try await p.connect(loc, JSON.encode(a))
            XCTFail("connected while PIA refused the refreshed attempt")
        } catch {
            XCTAssertTrue(error is AuthError, "a refused refreshed attempt stopped being a sign-in problem")
            XCTAssertEqual(error.localizedDescription, "PIA refused that username or password")
        }
    }

    func testHttp400And403AndNonOKAddKeyRefreshOnce() async throws {
        let freshReply = Fixture.data("pia_addkey.json")
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        let pin = Server(name: "amsterdam", host: "nl1", ip: "1.1.1.1", publicKey: "", load: 0)
        for code in [400, 403, 200] {
            let a = Pia.Account(username: "refresh-status-\(code)", password: "pw", token: "old", tokenTime: now,
                                privateKey: "k", publicKey: "p")
            let asked = CallLog()
            var p = Pia()
            p.catalogue = { [] }
            p.tokenRequest = { _, _ in await asked.add("refresh"); return "fresh" }
            p.addKeyRequest = { _, token, _ in
                await asked.add(token)
                guard token == "old" else { return try Pia.parseAddKey(freshReply) }
                try Http.check(code, credentials: true)
                return try Pia.parseAddKey(D(#"{"status":"ERROR","message":"Login failed"}"#))
            }
            let blob = JSON.encode(a)
            let link = try await p.connect(Location(provider: "pia", pinned: pin), blob)
            _ = await p.signOut(blob)
            let calls = await asked.tokens
            XCTAssertEqual(calls, ["old", "refresh", "fresh"], "addKey status \(code)")
            XCTAssertEqual(link.server.host, pin.host)
        }
    }

    func testFirstAddKeyOutageDoesNotRefreshOrBlockAnotherPin() async throws {
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        let a = Pia.Account(username: "outage-siblings", password: "pw", token: "old", tokenTime: now,
                            privateKey: "k", publicKey: "p")
        let reply = Fixture.data("pia_addkey.json")
        let asked = CallLog()
        var p = Pia()
        p.catalogue = { [] }
        p.tokenRequest = { _, _ in await asked.add("refresh"); return "fresh" }
        p.addKeyRequest = { server, token, _ in
            await asked.add("\(server.cn):\(token)")
            if server.cn == "offline" { throw URLError(.notConnectedToInternet) }
            return try Pia.parseAddKey(reply)
        }
        let offline = Route(id: "offline", loc: Location(provider: "pia",
            pinned: Server(name: "offline", host: "offline", ip: "1.1.1.1", publicKey: "", load: 0)))
        let healthy = Route(id: "healthy", loc: Location(provider: "pia",
            pinned: Server(name: "healthy", host: "healthy", ip: "8.8.8.8", publicKey: "", load: 0)))
        let setup = Setup(routes: [offline, healthy], defaultRoute: offline.id, apps: ["app.healthy": healthy.id])
        let result = try await LinkPicker.pick(setup, keep: [:], applied: nil, appliedAccounts: [:],
            accounts: ["pia": JSON.encode(a)], last: [:]) { _ in p }
        if case .unreachable = result.blocked[offline.id] {} else { XCTFail("Expected a retryable outage") }
        XCTAssertNil(result.blocked[healthy.id])
        XCTAssertEqual(result.links[healthy.id]?.server.host, "healthy")
        let calls = await asked.tokens
        XCTAssertEqual(calls.sorted(), ["healthy:old", "offline:old"])
    }

    func testAccountBlobRoundTrips() throws {
        let a = Pia.Account(username: "p1234567", password: "pw", token: "tok", tokenTime: 1, privateKey: "k1", publicKey: "k2")
        XCTAssertEqual(try Pia.account(JSON.encode(a)), a)
    }

    func testParseFailuresDoNotQuoteTheReply() {
        let failures: [() throws -> Any] = [
            { try Pia.parseAddKey(D(#"{"status":"OK","server_key":"SECRET-KEY","server_port":"nope" "#)) },
            { try Pia.parseRegions(D(#"{"regions":"SECRET-LIST" "#)) }, { try Pia.account(#"{"username":"SECRET-USER" "#) },
        ]
        for f in failures {
            let e = thrown { try f() }
            XCTAssertNotNil(e)
            XCTAssertFalse(e?.localizedDescription.contains("SECRET") ?? true)
        }
    }
}

extension PiaTests {
    func testMaceIsThePageBlockingOption() {
        XCTAssertEqual(Pia().protection?.label, "MACE")
        XCTAssertEqual(Pia().blockingDns { _ in nil }, "10.0.0.244")
    }
}

private actor CallLog {
    private(set) var tokens: [String] = []
    func add(_ token: String) { tokens.append(token) }
}

private actor RefreshGate {
    private var entered = false
    private var startWaiter: CheckedContinuation<Void, Never>?
    private var resumeWaiter: CheckedContinuation<Void, Never>?

    func wait() async {
        entered = true
        startWaiter?.resume()
        await withCheckedContinuation { resumeWaiter = $0 }
    }

    func started() async {
        if !entered { await withCheckedContinuation { startWaiter = $0 } }
    }

    func release() { resumeWaiter?.resume() }
}
