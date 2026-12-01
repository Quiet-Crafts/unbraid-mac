import XCTest
import Synchronization

private func D(_ s: String) -> Data { Data(s.utf8) }
private func thrown(_ f: () throws -> some Any) -> Error? { do { _ = try f(); return nil } catch { return error } }
/// Stands in for the engine: the cipher "good" gives a preshared key, "short" one of the wrong size, anything else fails.
struct IvpnFake: Ivpn.Kyber {
    static let psk = Data(repeating: 7, count: 32).base64EncodedString()
    func keyPair() throws -> (public: String, private: String) { ("kem-public", "kem-private") }
    func psk(private key: String, cipher: String) throws -> String {
        guard key == "kem-private" else { throw Fail("wrong private key") }
        switch cipher {
        case "good": return Self.psk
        case "short": return Data(repeating: 1, count: 16).base64EncodedString()
        default: throw Fail("bad cipher")
        }
    }
}
private func session(_ reply: (Int, Data), _ account: String, _ privateKey: String) throws -> String {
    try Ivpn.session(reply, account, privateKey, kemPrivate: "kem-private", kyber: IvpnFake())
}
private func wg(_ l: Link) -> (server: Server, peer: WgPeer) {
    guard case .wg(let s, let p, _, _) = l else { fatalError("not a WireGuard link") }
    return (s, p)
}

final class IvpnTests: XCTestCase {
    private let list = try! Ivpn.parse(Fixture.data("ivpn_servers.json"))
    private let acct = Ivpn.Account(accountId: "i-ABCD-EFGH-IJKL", sessionToken: "session", privateKey: "cHJpdmF0ZS1wcml2YXRlLXByaXZhdGUtcHJpdmF0ZTE=", ipAddress: "172.16.34.56", psk: IvpnFake.psk)

    func testIncompleteSessionIsReleasedAndChallengesAreNot() async throws {
        let deleted = Mutex<[String]>([])
        var provider = Ivpn()
        provider.kyberOverride = IvpnFake()
        provider.newSession = { _ in (200, Data(#"{"status":200,"token":"tok"}"#.utf8)) }
        provider.deleteSession = { token in deleted.withLock { $0.append(token) }; return (200, Data()) }
        do { _ = try await provider.signIn(["account": "i-ABCD-EFGH-IJKL"]); XCTFail("expected failure") } catch { }
        XCTAssertEqual(deleted.withLock { $0 }, ["tok"])
        provider.newSession = { _ in (200, Data(#"{"status":200,"token":"empty-ip","wireguard":{"ip_address":""}}"#.utf8)) }
        do { _ = try await provider.signIn(["account": "i-ABCD-EFGH-IJKL"]); XCTFail("expected failure") } catch { }
        XCTAssertEqual(deleted.withLock { $0 }, ["tok", "empty-ip"])
        provider.newSession = { _ in (400, Data(#"{"status":70011}"#.utf8)) }
        do { _ = try await provider.signIn(["account": "i-ABCD-EFGH-IJKL"]); XCTFail("expected challenge") } catch { XCTAssertTrue(error is Challenge) }
        XCTAssertEqual(deleted.withLock { $0 }, ["tok", "empty-ip"])
    }

    func testAlreadyRemovedSessionIsReleased() {
        XCTAssertTrue(Ivpn.released((200, Data())))
        XCTAssertTrue(Ivpn.released((400, Data(#"{"status":601}"#.utf8))))
        XCTAssertTrue(Ivpn.released((401, Data())))
        XCTAssertFalse(Ivpn.released((500, Data())))
        // IVPN's own status decides over a 2xx HTTP answer.
        XCTAssertTrue(Ivpn.released((200, Data(#"{"status":200}"#.utf8))))
        XCTAssertTrue(Ivpn.released((200, Data(#"{"status":601}"#.utf8))))
        XCTAssertFalse(Ivpn.released((200, Data(#"{"status":500}"#.utf8))))
        XCTAssertFalse(Ivpn.released((200, Data(#"{"status":602}"#.utf8))))
        XCTAssertFalse(Ivpn.released((200, Data(#"{"status":500,"data":[]}"#.utf8))), "a field it doesn't expect hides nothing")
        XCTAssertFalse(Ivpn.released((200, Data(#"{"status":"500"}"#.utf8))))
        XCTAssertTrue(Ivpn.released((200, Data(#"{"message":"ok"}"#.utf8))))
    }

    func testCountriesAreGroupedAndKeyed() throws {
        let cs = Ivpn.countries(list)
        XCTAssertEqual(cs.map(\.name), ["Argentina", "Netherlands", "Sweden", "United States"])
        XCTAssertEqual(cs.map(\.code), ["AR", "NL", "SE", "US"])
        XCTAssertEqual(Set(cs.map(\.id)).count, cs.count)
        let us = try XCTUnwrap(cs.first { $0.code == "US" })
        XCTAssertGreaterThan(us.cities.count, 5)
        XCTAssertTrue(us.cities.allSatisfy { $0.key!.hasSuffix(".wg.ivpn.net") })
        XCTAssertEqual(us.cities.map(\.name), us.cities.map(\.name).sorted())
        XCTAssertEqual(Set(us.cities.map(\.key)).count, us.cities.count)
        XCTAssertEqual(us.serverCount, list.wireguard.filter { $0.countryCode == "US" }.reduce(0) { $0 + $1.hosts.count })
    }

    func testMissingAndNullHostKeysPreserveHealthySiblings() throws {
        let key = try XCTUnwrap(list.wireguard.first?.hosts.first?.publicKey)
        for field in ["", #", "public_key":null"#] {
            let live = try Ivpn.parse(D(#"""
            {"wireguard":[{"gateway":"ams.wg.ivpn.net","country_code":"NL","country":"Netherlands","city":"Amsterdam","hosts":[
                {"hostname":"blank","host":"198.51.100.1","local_ip":"172.16.0.1"\#(field)},
                {"hostname":"healthy","host":"198.51.100.2","local_ip":"172.16.0.1","public_key":"\#(key)"}
            ]}]}
            """#))
            let loc = Location(provider: "ivpn")
            XCTAssertEqual(live.match(loc, listed: true).map { $0.1.hostname }, ["blank", "healthy"])
            XCTAssertEqual(live.wireguard.first?.hosts.first?.publicKey, "")
            XCTAssertEqual(try Ivpn.link(live, loc, acct).server.host, "healthy")
        }
    }

    func testHostKeysAreWireGuardKeys() {
        let hosts = list.wireguard.flatMap(\.hosts)
        XCTAssertFalse(hosts.isEmpty)
        XCTAssertTrue(hosts.allSatisfy { $0.publicKey.count == 44 && validWgKey($0.publicKey) })
    }

    /// The server carries its gateway's country (a multi-hop needs two) and its multi-hop port, wherever it was picked from.
    func testTheServerCarriesItsCountryAndMultiHopPort() throws {
        let anywhere = wg(try Ivpn.link(list, Location(provider: "ivpn"), acct))
        let host = try XCTUnwrap(list.wireguard.flatMap { g in g.hosts.map { (g, $0) } }.first { $0.1.hostname == anywhere.server.host })
        XCTAssertEqual(anywhere.server.country, host.0.countryCode.uppercased())
        XCTAssertEqual(anywhere.peer.hopPort, host.1.multihopPort)
    }

    func testCountryLinkPicksTheLeastLoadedHost() throws {
        let l = wg(try Ivpn.link(list, Location(provider: "ivpn", countryCode: "NL"), acct))
        let best = try XCTUnwrap(list.wireguard.filter { $0.countryCode == "NL" }.flatMap(\.hosts).min { $0.load < $1.load })
        XCTAssertEqual(l.server.host, best.hostname)
        XCTAssertEqual(l.peer.publicKey, best.publicKey)
        XCTAssertEqual(l.peer.endpoint, "\(best.host):2049")
        XCTAssertEqual(l.peer.address, ["172.16.34.56/32"])
        XCTAssertEqual(l.peer.dns, ["172.16.0.1"])
        XCTAssertEqual(l.peer.allowedIps, ["0.0.0.0/0"])
        XCTAssertEqual(l.peer.privateKey, acct.privateKey)
        XCTAssertEqual(l.server.city, "Amsterdam")
    }

    /// IVPN's status list marks some servers inactive or in maintenance: automatic picks and the server list put those
    /// last, whatever their load, and take one only when nothing else is left.
    func testServersThatAreDownComeLast() async throws {
        let down = try Ivpn.down(D(#"""
        {"servers":[{"is_active":false,"in_maintenance":false,"hosts":{"wireguard":{"hostname":"a"}}},
        {"is_active":true,"in_maintenance":true,"hosts":{"wireguard":{"hostname":" b "}}},
        {"is_active":true,"in_maintenance":false,"hosts":{"wireguard":{"hostname":"c"}}},
        {"is_active":false,"hosts":{}}]}
        """#))
        XCTAssertEqual(down, ["a", "b"])
        let nl = list.wireguard.filter { $0.countryCode == "NL" }.flatMap(\.hosts).sorted { $0.load < $1.load }
        XCTAssertGreaterThan(nl.count, 1)
        var withDown = list
        withDown.down = [nl[0].hostname]
        XCTAssertEqual(wg(try Ivpn.link(withDown, Location(provider: "ivpn", countryCode: "NL"), acct)).server.host, nl[1].hostname)
        withDown.down = Set(nl.map(\.hostname))
        XCTAssertEqual(wg(try Ivpn.link(withDown, Location(provider: "ivpn", countryCode: "NL"), acct)).server.host, nl[0].hostname)
        // The server list: down ones last; no status list read, nothing changes.
        var p = Ivpn()
        p.catalogue = { [list] in list }
        p.status = { [nl] in [nl[0].hostname] }
        let listed = try await p.servers(Location(provider: "ivpn", countryCode: "NL"), "", limit: 50)
        XCTAssertEqual(listed.last?.host, nl[0].hostname)
        p.status = { [] }
        let plain = try await p.servers(Location(provider: "ivpn", countryCode: "NL"), "", limit: 50)
        XCTAssertEqual(plain.first?.host, nl[0].hostname)
    }

    /// The server list says more about each server: out of service, and the company hosting it. Notes never make two
    /// servers differ, and are never saved with a pin.
    func testServerNotes() throws {
        var l = try Ivpn.parse(D(#"{"wireguard":[{"gateway":"nl.wg.ivpn.net","country_code":"NL","country":"Netherlands","city":"Amsterdam","hosts":[{"hostname":"nl1.wg.ivpn.net","host":"1.2.3.4","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","local_ip":"172.16.0.1/12","load":5,"isp":" Datapacket "},{"hostname":"nl2.wg.ivpn.net","host":"1.2.3.5","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","local_ip":"172.16.0.1/12","load":50}]}]}"#))
        l.down = ["nl1.wg.ivpn.net"]
        let listed = Ivpn.listed(l, Location(provider: "ivpn", countryCode: "NL"), limit: 10)
        XCTAssertEqual(listed.map(\.host), ["nl2.wg.ivpn.net", "nl1.wg.ivpn.net"])
        XCTAssertEqual(listed.map(\.note), [nil, "Out of service · Datapacket"])
        XCTAssertEqual(listed.map(\.flagged), [false, true])
        var plain = listed[1]; plain.note = nil; plain.flagged = false
        XCTAssertEqual(plain, listed[1])
        let saved = try JSONDecoder().decode(Server.self, from: JSONEncoder().encode(listed[1]))
        XCTAssertNil(saved.note); XCTAssertFalse(saved.flagged)
    }

    func testCityLinkStaysInThatGateway() throws {
        let l = wg(try Ivpn.link(list, Location(provider: "ivpn", countryCode: "US", region: "us-ny.wg.ivpn.net"), acct))
        XCTAssertEqual(l.server.city, "New York, NY")
        XCTAssertTrue(l.server.host.hasPrefix("us-ny"))
    }

    func testPinnedServerNeedsNoList() throws {
        let sv = wg(try Ivpn.link(list, Location(provider: "ivpn", countryCode: "SE"), acct)).server
        XCTAssertEqual(wg(try Ivpn.link(nil, Location(provider: "ivpn", pinned: sv), acct)).server, sv)
    }

    func testOutOfRangeLoadIsClamped() throws {
        func load(_ n: String) throws -> Int {
            let l = try Ivpn.parse(D(#"{"wireguard":[{"gateway":"nl.wg.ivpn.net","country_code":"NL","country":"Netherlands","city":"Amsterdam","hosts":[{"hostname":"nl1.wg.ivpn.net","host":"1.2.3.4","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","local_ip":"172.16.0.1/12","load":"# + n + "}]}]}"))
            return wg(try Ivpn.link(l, Location(provider: "ivpn", countryCode: "NL"), acct)).server.load
        }
        XCTAssertEqual(try load("1e300"), 100)
        XCTAssertEqual(try load("-1e300"), 0)
        XCTAssertEqual(try load("42.4"), 42)
    }

    func testHostsWithAMalformedKeyOrResolverAreSkipped() throws {
        func host(_ name: String, key: String, localIp: String, load: Int) -> String {
            #"{"hostname":"\#(name)","host":"1.2.3.\#(load)","public_key":"\#(key)","local_ip":"\#(localIp)","load":\#(load)}"#
        }
        let hosts = [host("bad-key", key: "k", localIp: "172.16.0.1/12", load: 1), host("bad-dns", key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", localIp: "dns.example", load: 2),
                     host("good", key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", localIp: "172.16.0.1/12", load: 3)]
        let l = try Ivpn.parse(D(#"{"wireguard":[{"gateway":"nl.wg.ivpn.net","country_code":"NL","country":"Netherlands","city":"Amsterdam","hosts":["# + hosts.joined(separator: ",") + "]}]}"))
        // The lowest load would be picked: a bad row is never it.
        let p = wg(try Ivpn.link(l, Location(provider: "ivpn", countryCode: "NL"), acct))
        XCTAssertEqual(p.server.host, "good")
        XCTAssertEqual(p.peer.dns, ["172.16.0.1"])
        // A pinned host that is still listed is not gone: its route tries again once the list is right.
        for name in ["bad-key", "bad-dns"] {
            let pinned = Server(name: name, host: name, ip: "1.2.3.4", publicKey: "k", load: 0)
            do { _ = try Ivpn.link(l, Location(provider: "ivpn", pinned: pinned), acct); XCTFail(name) } catch {
                XCTAssertFalse(error is Catalog.Gone, name)
            }
        }
    }

    func testUnknownCountryFails() {
        XCTAssertNotNil(thrown { try Ivpn.link(list, Location(provider: "ivpn", countryCode: "ZZ"), acct) })
    }

    func testSessionReplies() throws {
        let ok = try session((200, D(#"{"status":200,"token":"tok","vpn_username":"u","vpn_password":"p","service_status":{"is_active":true},"wireguard":{"status":200,"message":"Success","ip_address":"172.16.1.2","kem_cipher1":"good"}}"#)), "i-ABCD-EFGH-IJKL", "priv")
        let account = try Ivpn.account(ok)
        XCTAssertEqual(account.accountId, "i-ABCD-EFGH-IJKL")
        XCTAssertEqual(account.ipAddress, "172.16.1.2")
        XCTAssertNotNil(account.createdAt)
        let limit = thrown { try session((400, D(#"{"status":602,"message":"You've reached the maximum number of connected devices","data":{"limit":5}}"#)), "a", "p") }
        // Every slot taken: the sign-in offers to sign the others out, for this very account.
        let full = try XCTUnwrap(limit as? SlotsFull)
        XCTAssertEqual(full.localizedDescription, "All 5 IVPN devices are in use.")
        XCTAssertEqual(full.url, "https://www.ivpn.net/clientarea/")
        XCTAssertEqual(full.account, "a")
        XCTAssertEqual(full.retry, ["force": "a"])
        XCTAssertTrue(full.confirm.contains("signs out every other device on this account"))
        // Already forced and still full: nothing more to offer.
        let forced = thrown { try Ivpn.session((400, D(#"{"status":602,"data":{"limit":5}}"#)), "a", "p", kemPrivate: "kem-private", kyber: IvpnFake(), force: true) }
        XCTAssertEqual(forced?.localizedDescription, "All 5 IVPN devices are in use. Sign out another device, then try again.")
        XCTAssertTrue(forced is AuthError)
        for body in [#"{"status":401,"message":"The provided Account ID is not valid"}"#, #"{"status":702,"message":"inactive"}"#, #"{"status":70001}"#] {
            XCTAssertTrue(thrown { try session((400, D(body)), "a", "p") } is AuthError)
        }
        let challenge = thrown { try session((400, D(#"{"status":70011}"#)), "a", "p") } as? Challenge
        XCTAssertEqual(challenge?.field.label, "Two-factor code")
        let captcha = thrown { try session((400, D(#"{"status":70001,"captcha_id":"safe-id","captcha_image":"data:image/png;base64,YWJj"}"#)), "a", "p") } as? Challenge
        XCTAssertEqual(captcha?.field.label, "Characters in the picture")
        XCTAssertEqual(captcha?.state["captcha_id"], "safe-id")
        XCTAssertEqual(captcha?.image, Data("abc".utf8))
        let bad = thrown { try session((502, D("<html>")), "a", "p") }
        XCTAssertNotNil(bad)
        XCTAssertFalse(bad is AuthError)
        XCTAssertEqual(signInFailure(bad!, "IVPN"), "IVPN answered with an error (HTTP 502). Try again later.")
        XCTAssertTrue(thrown { try session((401, D("<html>")), "a", "p") } is AuthError)
        XCTAssertEqual(thrown { try session((200, D("<html>")), "a", "p") }?.localizedDescription, "Unexpected reply from IVPN")
        // A body saying 200 doesn't make a failed HTTP answer a session.
        let conflicting = thrown { try session((502, D(#"{"status":200,"token":"tok","wireguard":{"ip_address":"172.16.1.2"}}"#)), "a", "p") }
        XCTAssertEqual(signInFailure(conflicting!, "IVPN"), "IVPN answered with an error (HTTP 502). Try again later.")
    }

    func testSessionAddressMustBeFourPlainNumbers() {
        for ip in ["x", "foo/32", "::1", "1.2.3/32", "01.2.3.4", "1.2.3.4.5", "host.example"] {
            let e = thrown { try session((200, D(#"{"status":200,"token":"tok","wireguard":{"ip_address":"\#(ip)"}}"#)), "a", "p") }
            XCTAssertEqual(e?.localizedDescription, "Unexpected reply from IVPN", ip)
        }
    }

    func testRetryChallengesAndRateLimit() {
        for (status, message) in [(70011, "Enter the code from your authenticator app."), (70012, "That code didn't work. Enter the current one."), (70001, "Type the characters in the picture."), (70002, "That didn't match. Try this picture.")] {
            let body = D("{\"status\":\(status),\"captcha_id\":\"safe\"}")
            let challenge = thrown { try session((400, body), "a", "p") } as? Challenge
            XCTAssertEqual(challenge?.message, message)
        }
        for body in [D("<html>"), D(#"{"status":429}"#), D(#"{"status":200}"#), D(#"{"status":401}"#)] {
            let error = thrown { try session((429, body), "a", "p") }!
            XCTAssertEqual(signInFailure(error, "IVPN"), "IVPN is limiting sign-in attempts. Wait a few minutes, then try again.")
        }
    }

    func testParseFailuresDoNotQuoteTheReply() {
        let failures: [() throws -> Any] = [
            { try session((200, D(#"{"status":200,"token":"SECRET-TOKEN" "#)), "a", "p") },
            { try Ivpn.account(#"{"sessionToken":"SECRET" "#) }, { try Ivpn.parse(D("SECRET-LIST")) },
        ]
        for f in failures {
            let e = thrown { try f() }
            XCTAssertNotNil(e)
            XCTAssertFalse(e?.localizedDescription.contains("SECRET") ?? true)
        }
        let noAddress = thrown { try session((200, D(#"{"status":200,"token":"t"}"#)), "a", "p") }
        XCTAssertNotNil(noAddress)
        XCTAssertFalse(noAddress is AuthError)
        let unknown = thrown { try session((400, D(#"{"status":999,"message":"echoes SECRET"}"#)), "a", "p") }
        XCTAssertNotNil(unknown)
        XCTAssertFalse(unknown?.localizedDescription.contains("SECRET") ?? true)
    }

    func testBadAccountIdIsRejectedBeforeAnyRequest() async {
        for bad in ["", "i-ABCD", "x-ABCD-EFGH-IJKL", "1234567890"] {
            do { _ = try await Ivpn().signIn(["account": bad]); XCTFail("accepted \(bad)") } catch {
                XCTAssertEqual(error.localizedDescription, "Account ID must look like i-XXXX-XXXX-XXXX or ivpnXXXXXXXX")
            }
        }
    }
    func testOldAccountAndPlanDecode() throws {
        let old = #"{"accountId":"a","sessionToken":"t","privateKey":"p","ipAddress":"172.16.0.2"}"#
        XCTAssertNil(try Ivpn.account(old).device)
        let reply = #"{"status":200,"token":"t","device_name":"Mac","service_status":{"current_plan":"IVPN Pro","available_plans":[{"name":"Pro","device_limit":7}]},"wireguard":{"ip_address":"172.16.0.2/32","kem_cipher1":"good"}}"#
        let a = try Ivpn.account(session((200, D(reply)), "a", "p"))
        XCTAssertEqual(a.limit, 7); XCTAssertEqual(a.device, "Mac")
    }
    func testOptionsAndPorts() throws {
        let body = #"{"config":{"ports":{"wireguard":[{"type":"UDP","port":2049},{"type":"UDP","port":443},{"type":"TCP","port":80}]},"antitracker_plus":{"DnsServers":[{"Description":"Example","Normal":"10.0.0.1","Hardcore":"10.0.0.2"}]}}}"#
        let l = try Ivpn.parse(D(body))
        XCTAssertEqual(l.ports, [443, 2049])
        XCTAssertEqual(Ivpn.options(l).map(\.key), ["list", "hardcore", "disguise", "port"])
        let p = Ivpn()
        XCTAssertFalse(try XCTUnwrap(p.option("port")).accepts("9999"))
        XCTAssertTrue(try XCTUnwrap(Ivpn.options(l).first { $0.key == "port" }).accepts("443"))
        // A port of your own: any UDP port within IVPN's ranges, typed; nothing else.
        let port = try XCTUnwrap(Ivpn.options(l).first { $0.key == "port" })
        for ok in ["5500", "19999", "30000", "65000", "8443"] { XCTAssertTrue(port.allows(typed: ok), ok); XCTAssertTrue(port.accepts(ok), ok) }
        for bad in ["5499", "20000", "29999", "65001", "", "+6000", "６０００", "6000 ", "-1"] { XCTAssertFalse(port.allows(typed: bad), bad) }
        var s = Setup()
        s.opts["ivpn"] = ["port": "8443"]
        XCTAssertEqual(s.opt("ivpn", "port"), "8443")
        XCTAssertEqual(p.blockingDns { ["list":"10.0.0.1|10.0.0.2", "hardcore":"on"][$0] }, "10.0.0.2")
        XCTAssertEqual(p.blockingDns { _ in "bad|bad" }, "10.0.254.2")
    }

    func testStatusAndRevocation() async throws {
        let blob = JSON.encode(acct)
        var p = Ivpn()
        p.statusRequest = { _ in (200, D(#"{"status":200,"device_name":"Mac"}"#)) }
        let device = try await p.device(blob)
        XCTAssertEqual(device, "Named Mac. See all your devices in the IVPN client area")
        p.statusRequest = { _ in (401, Data()) }
        let revoked = try await p.revoked(blob)
        XCTAssertTrue(revoked)
        p.statusRequest = { _ in throw Fail("offline") }
        let offline = try await p.revoked(blob)
        XCTAssertFalse(offline)
    }
    // MARK: Sign out the other devices

    /// `force` only for the very account the user agreed for: an ID changed since never inherits it.
    func testForceIsSentOnlyForTheAgreedAccount() throws {
        func body(_ account: String, _ input: [String: String]) -> [String: Any] {
            Ivpn.sessionBody(account, publicKey: "pk", kemPublic: "kp", input: input)
        }
        XCTAssertEqual(body("i-AAAA", [:])["force"] as? Bool, false)
        XCTAssertEqual(body("i-AAAA", ["force": "i-AAAA"])["force"] as? Bool, true)
        XCTAssertEqual(body("i-BBBB", ["force": "i-AAAA"])["force"] as? Bool, false)
        XCTAssertEqual(body("i-AAAA", ["force": ""])["force"] as? Bool, false)
        XCTAssertEqual(body("i-AAAA", ["force": "i-aaaa"])["force"] as? Bool, false)
        // The rest of the request is as before, the quantum-safe key included, and two-factor answers go along.
        let b = body("i-AAAA", ["confirmation": " 123 456 ", "captcha": "", "captcha_id": "id1"])
        XCTAssertEqual(b["username"] as? String, "i-AAAA")
        XCTAssertEqual(b["kem_public_key1"] as? String, "kp")
        XCTAssertEqual(b["kem_library_version"] as? String, "0.10.0")
        XCTAssertEqual(b["confirmation"] as? String, "123456")
        XCTAssertNil(b["captcha"])
        XCTAssertEqual(b["captcha_id"] as? String, "id1")
        XCTAssertEqual(Ivpn.accountId(" i-ABCD-EFGH-IJKL\n"), "i-ABCD-EFGH-IJKL")
        // A forced sign-in that IVPN then asks a question of stays forced when the question is answered.
        let two = thrown { try Ivpn.session((400, D(#"{"status":70011}"#)), "i-AAAA", "p", kemPrivate: "kem-private", kyber: IvpnFake(), force: true) } as? Challenge
        XCTAssertEqual(two?.state["force"], "i-AAAA")
        let captcha = thrown { try Ivpn.session((400, D(#"{"status":70001,"captcha_id":"cid","captcha_image":"data:image/png;base64,YWJj"}"#)), "i-AAAA", "p", kemPrivate: "kem-private", kyber: IvpnFake(), force: true) } as? Challenge
        XCTAssertEqual(captcha?.state, ["captcha_id": "cid", "force": "i-AAAA"])
        let plain = thrown { try session((400, D(#"{"status":70011}"#)), "i-AAAA", "p") } as? Challenge
        XCTAssertNil(plain?.state["force"])
    }

    /// The whole sign-in: refused with the offer first, then sent forced for the account agreed, and only then.
    func testSignInOffersThenForces() async throws {
        let sent = Mutex<[Bool]>([])
        var provider = Ivpn()
        provider.kyberOverride = IvpnFake()
        provider.newSession = { json in
            let force = ((try? JSONSerialization.jsonObject(with: Data(json.utf8))) as? [String: Any])?["force"] as? Bool == true
            sent.withLock { $0.append(force) }
            if force { return (200, D(#"{"status":200,"token":"tok","wireguard":{"ip_address":"172.16.1.2","kem_cipher1":"good"}}"#)) }
            return (400, D(#"{"status":602,"data":{"limit":5}}"#))
        }
        let acct = "i-ABCD-EFGH-IJKL"
        var offer: SlotsFull?
        do { _ = try await provider.signIn(["account": acct]); XCTFail("expected the offer") } catch { offer = error as? SlotsFull }
        let agreed = try XCTUnwrap(offer)
        XCTAssertEqual(sent.withLock { $0.last }, false)
        // Another ID typed after the offer isn't forced, whatever the agreement says.
        do { _ = try await provider.signIn(["account": "i-WXYZ-WXYZ-WXYZ"].merging(agreed.retry) { $1 }); XCTFail("expected the offer again") } catch { XCTAssertTrue(error is SlotsFull) }
        XCTAssertEqual(sent.withLock { $0.last }, false)
        // The account agreed for goes through, forced.
        let blob = try await provider.signIn(["account": acct].merging(agreed.retry) { $1 })
        XCTAssertEqual(sent.withLock { $0.last }, true)
        XCTAssertEqual(try Ivpn.account(blob).psk, IvpnFake.psk)
    }

    // MARK: Disguise

    /// The list with IVPN's V2Ray section: the account-wide user id and the WireGuard port its servers forward to.
    private func v2List(_ id: Any = "27de860d-5601-412d-8b71-baa048a94b98", port: Any = 15351) throws -> Ivpn.ServerList {
        var body = try XCTUnwrap(JSONSerialization.jsonObject(with: Fixture.data("ivpn_servers.json")) as? [String: Any])
        body["config"] = ["ports": ["wireguard": [["type": "UDP", "port": 2049]], "v2ray": ["id": id, "wireguard": [["type": "UDP", "port": port]]]]]
        return try Ivpn.parse(JSONSerialization.data(withJSONObject: body))
    }

    /// With Disguise on, the pick is among the hosts the list gives V2Ray data for: the lowest-load host of a city that
    /// can't carry it is passed over. Only when no host can does the pick fall back to the whole pool, so the picker
    /// still names a real server in `NoDisguise`.
    func testDisguiseSkipsAHostWithoutV2RayData() async throws {
        // The fixture's list with IVPN's V2Ray section, minus the V2Ray address of the hosts named.
        func list(without missing: [String]) throws -> Ivpn.ServerList {
            var body = try XCTUnwrap(JSONSerialization.jsonObject(with: Fixture.data("ivpn_servers.json")) as? [String: Any])
            body["config"] = ["ports": ["wireguard": [["type": "UDP", "port": 2049]], "v2ray": ["id": "27de860d-5601-412d-8b71-baa048a94b98", "wireguard": [["type": "UDP", "port": 15351]]]]]
            var gateways = try XCTUnwrap(body["wireguard"] as? [[String: Any]])
            for g in gateways.indices {
                var hosts = try XCTUnwrap(gateways[g]["hosts"] as? [[String: Any]])
                for h in hosts.indices where missing.contains(hosts[h]["hostname"] as? String ?? "") { hosts[h]["v2ray"] = nil }
                gateways[g]["hosts"] = hosts
            }
            body["wireguard"] = gateways
            return try Ivpn.parse(JSONSerialization.data(withJSONObject: body))
        }
        let loc = Location(provider: "ivpn", countryCode: "NL")
        let mixed = try list(without: ["nl2.wg.ivpn.net"])
        let none = try list(without: ["nl2.wg.ivpn.net", "nl3.wg.ivpn.net", "nl5.wg.ivpn.net"])
        let blob = JSON.encode(acct)
        var p = Ivpn()
        p.status = { [] }
        p.catalogue = { mixed }
        // Off, and on a city where nothing can carry it: the lowest load still wins, as before.
        let plain = wg(try await p.connect(loc, blob, opts: ["disguise": "off"]))
        XCTAssertEqual(plain.server.host, "nl2.wg.ivpn.net")
        XCTAssertNil(plain.peer.disguise)
        var blind = p
        blind.catalogue = { none }
        let blindOn = wg(try await blind.connect(loc, blob, opts: ["disguise": "on"]))
        XCTAssertEqual(blindOn.server.host, "nl2.wg.ivpn.net")
        XCTAssertNil(blindOn.peer.disguise)
        // On: the next host that has V2Ray data, so the route runs disguised instead of being blocked.
        let on = wg(try await p.connect(loc, blob, opts: ["disguise": "on"]))
        XCTAssertEqual(on.server.host, "nl3.wg.ivpn.net")
        XCTAssertNotNil(on.peer.disguise)
    }

    func testDisguiseComesFromTheListsV2RaySection() throws {
        let id = "27de860d-5601-412d-8b71-baa048a94b98"
        let l = try v2List()
        let loc = Location(provider: "ivpn", countryCode: "NL")
        guard case .wg(let server, let peer, _, _) = try Ivpn.link(l, loc, acct) else { return XCTFail("not WireGuard") }
        let host = try XCTUnwrap(l.wireguard.flatMap(\.hosts).first { $0.hostname == server.host })
        XCTAssertNotNil(host.v2ray)
        XCTAssertEqual(peer.disguise, Disguise(vmess: Vmess(server: try XCTUnwrap(host.v2ray), port: 80, uuid: id), wgPort: 15351))
        XCTAssertNil(peer.vmess, "the hop is added only when Disguise is on")
        XCTAssertEqual(peer.endpoint, "\(server.ip):2049")
        // The option is always there, off by default; the quantum-safe key stays on the peer.
        XCTAssertEqual(Providers.get("ivpn")?.option("disguise")?.defaultValue, "off")
        XCTAssertTrue(Ivpn.options(l).contains { $0.key == "disguise" })
        XCTAssertEqual(peer.presharedKey, IvpnFake.psk)
        // A list without the section, a host without an address, a bad id or port: no disguise (the route then stays off).
        XCTAssertNil(wg(try Ivpn.link(list, loc, acct)).peer.disguise)
        XCTAssertNil(Ivpn.disguise(l, Ivpn.Host(hostname: "h", host: "1.2.3.4", publicKey: "k", localIp: "172.16.0.1/12", v2ray: nil)))
        XCTAssertNil(Ivpn.disguise(l, Ivpn.Host(hostname: "h", host: "1.2.3.4", publicKey: "k", localIp: "172.16.0.1/12", v2ray: "10.0.0.1")))
        XCTAssertNil(Ivpn.disguise(try v2List("not-an-id"), host))
        XCTAssertNil(Ivpn.disguise(try v2List(port: 65536), host))
        // A V2Ray section of another shape never spoils the list.
        let odd = try v2List(42)
        XCTAssertFalse(odd.wireguard.isEmpty)
        XCTAssertNil(Ivpn.disguise(odd, host))
        // A pinned server is read again from the list for its V2Ray address.
        var pinned = loc
        pinned.pinned = server
        XCTAssertEqual(wg(try Ivpn.link(l, pinned, acct)).peer.disguise, peer.disguise)
    }

    /// With Disguise on, a pinned server during a list outage is an outage (the picker's saved tunnel may stand in), never a plain
    /// tunnel made from the saved values; with Disguise off the saved values still stand in.
    func testPinnedDisguiseNeedsTheListNow() async throws {
        struct Down: Error {}
        var p = Ivpn()
        p.catalogue = { throw Down() }
        var pinned = Location(provider: "ivpn", countryCode: "NL")
        pinned.pinned = Server(name: "nl1", host: "nl1.wg.ivpn.net", ip: "1.2.3.4", publicKey: "k", load: 0)
        let blob = JSON.encode(acct)
        do { _ = try await p.connect(pinned, blob, opts: ["disguise": "on"]); XCTFail("a plain tunnel under Disguise") } catch {}
        _ = try await p.connect(pinned, blob, opts: [:])
        _ = try await p.connect(pinned, blob, opts: ["disguise": "off"])
        // With a list read, the pin is looked up as before.
        let l = try v2List()
        p.catalogue = { l }
        let host = try XCTUnwrap(l.wireguard.flatMap(\.hosts).first)
        pinned.pinned = Server(name: host.hostname, host: host.hostname, ip: host.host, publicKey: host.publicKey, load: 0)
        let on = try await p.connect(pinned, blob, opts: ["disguise": "on"])
        XCTAssertNotNil(wg(on).peer.disguise)
    }

    func testAutomaticPortsUseOnlyListedPorts() throws {
        var body = try XCTUnwrap(JSONSerialization.jsonObject(with: Fixture.data("ivpn_servers.json")) as? [String: Any])
        body["config"] = ["ports": ["wireguard": [["type": "UDP", "port": 443], ["type": "UDP", "port": 2049], ["type": "UDP", "port": 9999]]]]
        let l = try Ivpn.parse(JSONSerialization.data(withJSONObject: body))
        guard case .wg(_, _, let ports, _) = try Ivpn.link(l, Location(provider: "ivpn"), acct) else { return XCTFail("not WireGuard") }
        XCTAssertEqual(ports, [2049, 443])
    }


    // MARK: Quantum-safe keys


    func testSignInSendsTheKemFieldsAndKeepsThePresharedKey() async throws {
        let sent = Mutex<[String: Any]>([:])
        var provider = Ivpn()
        provider.kyberOverride = IvpnFake()
        provider.newSession = { json in
            sent.withLock { $0 = (try? JSONSerialization.jsonObject(with: Data(json.utf8))) as? [String: Any] ?? [:] }
            return (200, D(#"{"status":200,"token":"tok","wireguard":{"ip_address":"172.16.1.2","kem_cipher1":"good"}}"#))
        }
        let blob = try await provider.signIn(["account": "i-ABCD-EFGH-IJKL"])
        let body = sent.withLock { $0 }
        XCTAssertEqual(body["kem_public_key1"] as? String, "kem-public")
        XCTAssertEqual(body["kem_library_version"] as? String, "0.10.0")
        XCTAssertNotNil(body["wg_public_key"])
        let a = try Ivpn.account(blob)
        XCTAssertEqual(a.psk, IvpnFake.psk)
        XCTAssertNotNil(a.keyAt)
        XCTAssertNil(a.pending)
        XCTAssertEqual(provider.quantumSafe(blob), true)
    }

    func testSignInWithoutAUsableKeyFailsAndFreesTheSession() async {
        for reply in [#"{"status":200,"token":"tok","wireguard":{"ip_address":"172.16.1.2"}}"#,
                      #"{"status":200,"token":"tok","wireguard":{"ip_address":"172.16.1.2","kem_cipher1":""}}"#,
                      #"{"status":200,"token":"tok","wireguard":{"ip_address":"172.16.1.2","kem_cipher1":"garbage"}}"#,
                      #"{"status":200,"token":"tok","wireguard":{"ip_address":"172.16.1.2","kem_cipher1":"short"}}"#] {
            let deleted = Mutex<[String]>([])
            var provider = Ivpn()
            provider.kyberOverride = IvpnFake()
            provider.newSession = { _ in (200, D(reply)) }
            provider.deleteSession = { token in deleted.withLock { $0.append(token) }; return (200, Data()) }
            do { _ = try await provider.signIn(["account": "i-ABCD-EFGH-IJKL"]); XCTFail("signed in without a key: \(reply)") } catch {
                XCTAssertEqual(error.localizedDescription, Ivpn.noQuantumKey)
            }
            XCTAssertEqual(deleted.withLock { $0 }, ["tok"], reply)
        }
    }

    func testOldBlobsDecodeWithoutTheNewFields() throws {
        let old = try Ivpn.account(#"{"accountId":"a","sessionToken":"t","privateKey":"p","ipAddress":"172.16.0.2"}"#)
        XCTAssertNil(old.psk); XCTAssertNil(old.keyAt); XCTAssertNil(old.pending)
        XCTAssertEqual(Ivpn().quantumSafe(JSON.encode(old)), false)
        // The field names are the Android app's.
        let full = try Ivpn.account(#"{"accountId":"a","sessionToken":"t","privateKey":"p","ipAddress":"172.16.0.2","psk":"k","keyAt":1700000000000,"pending":{"privateKey":"a","publicKey":"b","kemPublic":"c","kemPrivate":"d"}}"#)
        XCTAssertEqual(full.psk, "k"); XCTAssertEqual(full.keyAt, 1_700_000_000_000); XCTAssertEqual(full.pending?.kemPrivate, "d")
    }

    func testTrustNeedsTheKeyAndThePresharedKey() throws {
        let blob = JSON.encode(acct)
        let p = Ivpn()
        let link = try Ivpn.link(list, Location(provider: "ivpn", countryCode: "NL"), acct)
        XCTAssertEqual(wg(link).peer.presharedKey, IvpnFake.psk)
        XCTAssertTrue(p.trusts(link, blob))
        var other = acct
        other.psk = Data(repeating: 9, count: 32).base64EncodedString()
        XCTAssertFalse(p.trusts(link, JSON.encode(other)), "another preshared key")
        other = acct; other.privateKey = "b3RoZXItb3RoZXItb3RoZXItb3RoZXItb3RoZXI="
        XCTAssertFalse(p.trusts(link, JSON.encode(other)), "another key")
        // A tunnel made without a preshared key is never trusted, and an account without one trusts nothing.
        guard case .wg(let server, var peer, let ports, let entries) = link else { return XCTFail("not WireGuard") }
        peer.presharedKey = nil
        XCTAssertFalse(p.trusts(.wg(server, peer, ports: ports, entries: entries), blob))
        other = acct; other.psk = nil
        XCTAssertFalse(p.trusts(.wg(server, peer, ports: ports, entries: entries), JSON.encode(other)))
        XCTAssertFalse(p.trusts(link, JSON.encode(other)))
        XCTAssertFalse(p.trusts(link, "not json"))
    }

    func testAnAccountWithoutAPresharedKeyNeverGetsAPlainTunnel() {
        var old = acct
        old.psk = nil
        let e = thrown { try Ivpn.link(list, Location(provider: "ivpn", countryCode: "NL"), old) }
        XCTAssertTrue(e is KeyNotReady)
        XCTAssertEqual(e?.localizedDescription, "Sign in to IVPN again to get its quantum-safe key: until then this route stays off.")
        XCTAssertTrue(thrown { try Ivpn.link(nil, Location(provider: "ivpn", pinned: Server(name: "x", host: "x", ip: "203.0.113.20", publicKey: "", load: 0)), old) } is KeyNotReady)
    }

    /// A challenge answers for the account it was asked for, not for one typed or scanned afterwards.
    func testAChallengeFitsOnlyTheAccountItWasAskedFor() {
        var challenge = Challenge(message: "m", field: Field(key: "code", label: "Code"))
        challenge.asked = ["account": "i-AAAA-BBBB-CCCC"]
        XCTAssertTrue(challenge.fits(["account": "i-AAAA-BBBB-CCCC"]))
        XCTAssertFalse(challenge.fits(["account": "i-DDDD-EEEE-FFFF"]))
        XCTAssertFalse(challenge.fits([:]))
    }

    func testAFailedSignInSaysWhenItsSessionStaysOpen() async {
        var provider = Ivpn()
        provider.kyberOverride = IvpnFake()
        provider.newSession = { _ in (200, D(#"{"status":200,"token":"tok","wireguard":{"ip_address":"172.16.1.2"}}"#)) }
        provider.deleteSession = { _ in throw Fail("offline") }
        do { _ = try await provider.signIn(["account": "i-ABCD-EFGH-IJKL"]); XCTFail("signed in") } catch {
            // Marked, so the app can still say so once the sign-in form has closed.
            XCTAssertTrue(error is SessionLeftOpen)
            XCTAssertEqual(error.localizedDescription, "IVPN didn't send a quantum-safe key, so unbraid didn't finish signing in. Try again later. IVPN's new session couldn't be released either: remove it in the IVPN client area")
        }
        provider.deleteSession = { _ in (500, Data()) }
        do { _ = try await provider.signIn(["account": "i-ABCD-EFGH-IJKL"]); XCTFail("signed in") } catch {
            XCTAssertTrue(error.localizedDescription.hasSuffix("remove it in the IVPN client area"))
        }
    }


    /// Without the account (a keychain that can't be read yet), an IVPN tunnel without a preshared key is never vouched for.
    func testATunnelWithoutAPresharedKeyIsNeverVouchedFor() throws {
        let sv = Server(name: "nl1", host: "nl1.wg.ivpn.net", ip: "203.0.113.5", publicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", load: 0)
        var peer = WgPeer(name: "nl1", privateKey: "k", address: ["172.16.0.2/32"], publicKey: sv.publicKey, endpoint: "203.0.113.5:2049", allowedIps: ["0.0.0.0/0"])
        XCTAssertFalse(Ivpn().vouches(.wg(sv, peer)))
        peer.presharedKey = "not a key"
        XCTAssertFalse(Ivpn().vouches(.wg(sv, peer)))
        peer.presharedKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        XCTAssertTrue(Ivpn().vouches(.wg(sv, peer)))
    }
}
