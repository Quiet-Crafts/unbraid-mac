import CryptoKit
import Security
import Synchronization
import XCTest

private struct SeededRNG: RandomNumberGenerator {
    var state: UInt64
    init(_ seed: UInt64) { state = seed }
    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}

private func D(_ s: String) -> Data { Data(s.utf8) }
private func thrown(_ f: () throws -> some Any) -> Error? { do { _ = try f(); return nil } catch { return error } }
private func wg(_ l: Link) -> (server: Server, peer: WgPeer) {
    guard case .wg(let s, let p, _, _) = l else { fatalError("not a WireGuard link") }
    return (s, p)
}

final class MullvadTests: XCTestCase {
    override func setUp() {
        super.setUp()
        Mullvad.transport.forget()
    }

    override func tearDown() {
        Mullvad.transport.forget()
        super.tearDown()
    }

    private let list = try! Mullvad.parse(Fixture.data("mullvad_relays.json"))
    private let acct = Mullvad.Account(account: "1234567890123456", privateKey: "cHJpdmF0ZS1wcml2YXRlLXByaXZhdGUtcHJpdmF0ZTE=", ipv4Address: "10.66.12.34/32", deviceId: "dev-1")

    private func hex(_ s: String) -> Data {
        Data(stride(from: 0, to: s.count, by: 2).map { UInt8(s.dropFirst($0).prefix(2), radix: 16)! })
    }

    private func link(_ loc: Location, seed: UInt64) throws -> Link {
        var rng = SeededRNG(seed)
        return try Mullvad.link(list, loc, acct, using: &rng)
    }

    func testALiveUnusableKeyBlocksRatherThanReusingTheCache() async throws {
        let saved = try link(Location(provider: "mullvad", countryCode: "NL"), seed: 1)
        let route = Route(id: "main", loc: Location(provider: "mullvad", pinned: saved.server))
        let setup = Setup(routes: [route], defaultRoute: route.id)
        let blob = JSON.encode(acct)
        let last = [LinkPicker.cacheKey(route, account: blob): saved]
        let relay = try XCTUnwrap(list.usable.first { $0.hostname == saved.server.host })
        let locations = list.locations
        for key in ["", "not-a-key"] {
            var provider = Mullvad()
            provider.catalogue = {
                let live = Mullvad.Relay(hostname: relay.hostname, location: relay.location, ip: relay.ip, publicKey: key)
                return Mullvad.RelayList(locations: locations, wireguard: .init(relays: [live]))
            }
            defer { Mullvad.owned.reset() }
            let result = try await LinkPicker.pick(setup, keep: [:], applied: nil, appliedAccounts: [:],
                accounts: ["mullvad": blob], last: last) { _ in provider }
            if key.isEmpty {
                XCTAssertNil(result.links[route.id])
                XCTAssertTrue(result.remember.isEmpty)
                if case .unreachable = result.blocked[route.id] {} else { XCTFail("Expected a retryable block") }
            } else {
                XCTAssertEqual(result.links[route.id]?.server, saved.server)
            }
        }
    }

    func testATwoRoutePickReChecksTheFirstRouteAgainstTheLastList() async throws {
        actor Catalogue {
            var reads = 0
            let first: Mullvad.RelayList
            let changed: Mullvad.RelayList
            init(_ first: Mullvad.RelayList, _ changed: Mullvad.RelayList) { self.first = first; self.changed = changed }
            func next() -> Mullvad.RelayList { reads += 1; return reads == 1 ? first : changed }
        }
        let a = try XCTUnwrap(list.usable.first { $0.location == "nl-ams" })
        let b = try XCTUnwrap(list.usable.first { $0.location == "se-got" })
        let c = try XCTUnwrap(list.usable.first { $0.location == "nl-ams" && $0.hostname != a.hostname })
        func relay(_ r: Mullvad.Relay, owned: Bool) -> Mullvad.Relay {
            .init(hostname: r.hostname, location: r.location, ip: r.ip, publicKey: r.publicKey, owned: owned)
        }
        let lists = Catalogue(.init(locations: list.locations, wireguard: .init(relays: [relay(a, owned: true)])),
            .init(locations: list.locations, wireguard: .init(relays: [relay(a, owned: false), relay(b, owned: true), relay(c, owned: true)])))
        var provider = Mullvad()
        provider.catalogue = { await lists.next() }
        defer { Mullvad.owned.reset() }
        let nl = Route(id: "nl", loc: Location(provider: "mullvad", countryCode: "NL"))
        let se = Route(id: "se", loc: Location(provider: "mullvad", countryCode: "SE"))
        var setup = Setup(routes: [nl, se], defaultRoute: nl.id, apps: ["app.se": se.id])
        setup.opts["mullvad"] = ["owned": "on"]
        let result = try await LinkPicker.pick(setup, keep: [:], applied: nil, appliedAccounts: [:],
            accounts: ["mullvad": JSON.encode(acct)], last: [:]) { _ in provider }
        XCTAssertEqual(result.links[nl.id]?.server.host, c.hostname)
        XCTAssertEqual(result.links[se.id]?.server.host, b.hostname)
        XCTAssertTrue(result.blocked.isEmpty)
        let reads = await lists.reads
        XCTAssertEqual(reads, 3)
    }

    func testOwnedReplacementListCanDisqualifyTheOtherRouteOnTheFinalPass() async throws {
        actor Catalogue {
            var reads = 0
            let lists: [Mullvad.RelayList]
            init(_ lists: [Mullvad.RelayList]) { self.lists = lists }
            func next() throws -> Mullvad.RelayList {
                guard reads < lists.count else { throw Fail("Unexpected extra relay list request") }
                defer { reads += 1 }
                return lists[reads]
            }
        }
        let a = try XCTUnwrap(list.usable.first { $0.location == "nl-ams" })
        let b = try XCTUnwrap(list.usable.first { $0.location == "se-got" })
        let c = try XCTUnwrap(list.usable.first { $0.location == "nl-ams" && $0.hostname != a.hostname })
        func owned(_ r: Mullvad.Relay) -> Mullvad.Relay {
            .init(hostname: r.hostname, location: r.location, ip: r.ip, publicKey: r.publicKey, owned: true)
        }
        let lists = Catalogue([[a], [b], [c]].map { relays in
            .init(locations: list.locations, wireguard: .init(relays: relays.map(owned)))
        })
        var provider = Mullvad()
        provider.catalogue = { try await lists.next() }
        defer { Mullvad.owned.reset() }
        let nl = Route(id: "nl", loc: Location(provider: "mullvad", countryCode: "NL"))
        let se = Route(id: "se", loc: Location(provider: "mullvad", countryCode: "SE"))
        var setup = Setup(routes: [nl, se], defaultRoute: nl.id, apps: ["app.se": se.id])
        setup.opts["mullvad"] = ["owned": "on"]
        let result = try await LinkPicker.pick(setup, keep: [:], applied: nil, appliedAccounts: [:],
            accounts: ["mullvad": JSON.encode(acct)], last: [:]) { _ in provider }
        XCTAssertEqual(result.links.mapValues { $0.server.host }, [nl.id: c.hostname])
        XCTAssertEqual(Set(result.blocked.keys), [se.id])
        if case .unreachable = result.blocked[se.id] {} else { XCTFail("Expected a retryable block") }
        let reads = await lists.reads
        XCTAssertEqual(reads, 3)
    }

    func testAFailedReleaseRunsAtTheNextSignInWhenTheDeviceIsNotTheOneInUse() async throws {
        actor Calls {
            var attempts: [String] = []
            var tokenReads = 0
            func token() throws -> (Int, Data) {
                tokenReads += 1
                if tokenReads == 1 { throw URLError(.notConnectedToInternet) }
                return (200, D(#"{"access_token":"test-token"}"#))
            }
            func remove(_ path: String) throws -> Data {
                attempts.append(path)
                throw URLError(.notConnectedToInternet)
            }
        }
        for (device, readable, retry) in [("new-device", true, true), ("dev-1", true, false), ("new-device", false, false)] {
            let calls = Calls()
            var provider = Mullvad()
            provider.post = { url, _, _ in
                if url.hasSuffix("/auth/v1/token") { return try await calls.token() }
                return (201, D(#"{"id":"\#(device)","ipv4_address":"10.66.12.35/32"}"#))
            }
            provider.get = { _, _, _ in
                guard readable else { throw URLError(.notConnectedToInternet) }
                return D(#"[{"id":"dev-1","ipv4_address":"10.66.12.34/32"},{"id":"new-device","ipv4_address":"10.66.12.35/32"}]"#)
            }
            provider.remove = { path, _ in try await calls.remove(path) }
            let released = await provider.signOut(JSON.encode(acct))
            XCTAssertFalse(released)
            _ = try await provider.signIn(["account": acct.account])
            _ = try await provider.signIn(["account": acct.account])
            let attempts = await calls.attempts.map { $0.components(separatedBy: "/").last }
            XCTAssertEqual(attempts, retry ? ["dev-1", "dev-1"] : [])
        }
    }

    func testDeviceLimitRetriesRegistrationAfterThePendingRelease() async throws {
        actor Calls {
            var events: [String] = []
            var slotFreed = false

            func register() -> Bool {
                events.append("register")
                return slotFreed
            }

            func release(_ path: String, succeeds: Bool) throws {
                events.append("release:" + String(path.split(separator: "/").last ?? ""))
                guard events.count > 1, succeeds else { throw URLError(.notConnectedToInternet) }
                slotFreed = true
            }
        }
        for remainsFull in [false, true] {
            let calls = Calls()
            var provider = Mullvad()
            provider.post = { path, _, _ in
                if path.hasSuffix("/auth/v1/token") { return (200, D(#"{"access_token":"test-token"}"#)) }
                guard await calls.register() else { return (400, D(#"{"code":"MAX_DEVICES_REACHED"}"#)) }
                return (201, D(#"{"id":"new-device","ipv4_address":"10.66.12.35/32"}"#))
            }
            provider.remove = { path, _ in
                try await calls.release(path, succeeds: !remainsFull)
                return Data()
            }
            provider.get = { _, _, _ in throw Fail("unexpected device list request") }
            let released = await provider.signOut(JSON.encode(acct))
            XCTAssertFalse(released)
            do {
                let blob = try await provider.signIn(["account": acct.account])
                XCTAssertFalse(remainsFull)
                XCTAssertEqual(try Mullvad.account(blob).deviceId, "new-device")
            } catch let error as AuthError where remainsFull {
                XCTAssertEqual(error.url, "https://mullvad.net/account/devices")
            }
            let events = await calls.events
            XCTAssertEqual(events, ["release:dev-1", "register", "release:dev-1"] + (remainsFull ? [] : ["register"]))
        }
    }

    func testFullAccountKeepsPendingDeviceAfterDeleteTimeout() async throws {
        actor Calls {
            var events: [String] = []
            var deletes = 0

            func register() -> Bool {
                events.append("register")
                return deletes == 3
            }

            func remove(_ path: String) throws -> Data {
                events.append("release:" + String(path.split(separator: "/").last ?? ""))
                deletes += 1
                guard deletes == 3 else { throw URLError(.timedOut) }
                return Data()
            }
        }
        let calls = Calls()
        var provider = Mullvad()
        provider.post = { path, _, _ in
            if path.hasSuffix("/auth/v1/token") { return (200, D(#"{"access_token":"test-token"}"#)) }
            guard await calls.register() else { return (400, D(#"{"code":"MAX_DEVICES_REACHED"}"#)) }
            return (201, D(#"{"id":"new-device","ipv4_address":"10.66.12.35/32"}"#))
        }
        provider.remove = { path, _ in try await calls.remove(path) }
        provider.get = { _, _, _ in throw Fail("unexpected device list request") }
        let released = await provider.signOut(JSON.encode(acct))
        XCTAssertFalse(released)
        do {
            _ = try await provider.signIn(["account": acct.account])
            XCTFail("The first sign-in should still see a full account")
        } catch is AuthError {}
        let afterTimeout = await calls.events
        XCTAssertEqual(afterTimeout, ["release:dev-1", "register", "release:dev-1"])
        let blob = try await provider.signIn(["account": acct.account])
        XCTAssertEqual(try Mullvad.account(blob).deviceId, "new-device")
        let afterRecovery = await calls.events
        XCTAssertEqual(afterRecovery, afterTimeout + ["register", "release:dev-1", "register"])
    }

    func testPendingReleaseIsCancelledDuringRetryBackoff() async throws {
        var provider = Mullvad()
        let reset = provider.discardPendingRelease
        provider.post = { path, _, _ in
            if path.hasSuffix("/auth/v1/token") { return (200, D(#"{"access_token":"test-token"}"#)) }
            return (201, D(#"{"id":"new-device","ipv4_address":"10.66.12.35/32"}"#))
        }
        provider.get = { _, _, _ in
            D(#"[{"id":"dev-1","ipv4_address":"10.66.12.34/32"},{"id":"new-device","ipv4_address":"10.66.12.35/32"}]"#)
        }
        provider.remove = { _, _ in throw URLError(.notConnectedToInternet) }
        let released = await provider.signOut(JSON.encode(acct))
        XCTAssertFalse(released)
        provider.remove = { _, _ in
            reset()
            try await Task.sleep(for: .milliseconds(10))
            XCTFail("The pending DELETE retry survived Sign Out of Everything")
            return Data()
        }
        _ = try await provider.signIn(["account": acct.account])
    }

    func testOutstandingReleaseCannotRecreatePendingDeleteAfterDiscard() async throws {
        actor Calls {
            var deletes: [String] = []
            func deleted(_ path: String) { deletes.append(path) }
        }
        let calls = Calls()
        var provider = Mullvad()
        let discard = provider.discardPendingRelease
        let before = provider.releaseGeneration
        provider.post = { path, _, _ in
            if path.hasSuffix("/auth/v1/token") { return (200, D(#"{"access_token":"test-token"}"#)) }
            return (201, D(#"{"id":"new-device","ipv4_address":"10.66.12.35/32"}"#))
        }
        provider.get = { _, _, _ in
            D(#"[{"id":"dev-1","ipv4_address":"10.66.12.34/32"},{"id":"new-device","ipv4_address":"10.66.12.35/32"}]"#)
        }
        provider.remove = { path, _ in
            await calls.deleted(path)
            discard()
            throw URLError(.notConnectedToInternet)
        }
        let released = await provider.signOut(JSON.encode(acct), rememberingAt: before)
        XCTAssertFalse(released)
        let first = await calls.deletes
        XCTAssertFalse(first.isEmpty)
        _ = try await provider.signIn(["account": acct.account])
        let after = await calls.deletes
        XCTAssertEqual(first, after)
    }

    func testMissingAndNullRelayKeysPreserveHealthyRelays() throws {
        let key = try XCTUnwrap(list.usable.first?.publicKey)
        for field in ["", #", "public_key":null"#] {
            let live = try Mullvad.parse(D(#"""
            {"locations":{"nl-ams":{"country":"Netherlands","city":"Amsterdam"}},"wireguard":{"relays":[
                {"hostname":"blank","location":"nl-ams","ipv4_addr_in":"198.51.100.1"\#(field)},
                {"hostname":"healthy","location":"nl-ams","ipv4_addr_in":"198.51.100.2","public_key":"\#(key)"}
            ]}}
            """#))
            XCTAssertEqual(live.listed.map(\.hostname), ["blank", "healthy"])
            XCTAssertEqual(live.listed.first?.publicKey, "")
            XCTAssertEqual(live.usable.map(\.hostname), ["healthy"])
        }
    }

    func testLiveBlankKeyBlocksAnotherRouteKeepingTheSamePin() async throws {
        let saved = try link(Location(provider: "mullvad", countryCode: "NL"), seed: 1)
        let one = Route(id: "one", loc: Location(provider: "mullvad", pinned: saved.server))
        let two = Route(id: "two", loc: one.loc)
        let setup = Setup(routes: [one, two], defaultRoute: one.id, apps: ["app.two": two.id])
        let accounts = ["mullvad": JSON.encode(acct)]
        let relay = try XCTUnwrap(list.usable.first { $0.hostname == saved.server.host })
        let live = Mullvad.RelayList(locations: list.locations, wireguard: .init(relays: [
            .init(hostname: relay.hostname, location: relay.location, ip: relay.ip, publicKey: "")
        ]))
        var provider = Mullvad()
        provider.catalogue = { live }
        defer { Mullvad.owned.reset() }
        let result = try await LinkPicker.pick(setup, keep: [one.id: saved], applied: setup,
            appliedAccounts: accounts, accounts: accounts, last: [:]) { _ in provider }
        XCTAssertTrue(result.links.isEmpty)
        XCTAssertTrue(result.remember.isEmpty)
        XCTAssertEqual(result.blocked[one.id], result.blocked[two.id])
        if case .unreachable = result.blocked[two.id] {} else { XCTFail("Expected a retryable block") }
    }

    func testDerivationMatchesRfc7748() throws {
        let priv = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"))
        XCTAssertEqual(priv.publicKey.rawRepresentation, hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"))
    }

    func testGeneratedKeysAreWireGuardFormat() throws {
        let k = WgKeys.generate()
        XCTAssertEqual(k.privateKey.count, 44)
        XCTAssertEqual(k.publicKey.count, 44)
        let priv = try XCTUnwrap(Data(base64Encoded: k.privateKey))
        XCTAssertEqual(priv[0] & 7, 0)
        XCTAssertEqual(priv[31] & 0xC0, 64)
        XCTAssertEqual(Data(base64Encoded: k.publicKey), try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: priv).publicKey.rawRepresentation)
        XCTAssertNotEqual(k.privateKey, WgKeys.generate().privateKey)
    }

    func testCountriesAreGroupedAndKeyed() throws {
        let cs = Mullvad.countries(list)
        XCTAssertEqual(cs.map(\.name), ["Netherlands", "Sweden", "USA"])
        XCTAssertEqual(cs.map(\.code), ["NL", "SE", "US"])
        XCTAssertEqual(Set(cs.map(\.id)).count, cs.count)
        let se = try XCTUnwrap(cs.first { $0.code == "SE" })
        XCTAssertEqual(se.cities.compactMap(\.key).sorted(), ["se-got", "se-mma", "se-sto"])
        XCTAssertEqual(se.cities.map(\.name), se.cities.map(\.name).sorted())
        XCTAssertTrue(cs.allSatisfy { c in c.serverCount > 0 && c.cities.allSatisfy { $0.key!.hasPrefix(c.code.lowercased() + "-") } })
    }

    func testInactiveRelaysAreDropped() throws {
        XCTAssertTrue(list.wireguard.relays.contains { !$0.active })
        XCTAssertTrue(list.usable.allSatisfy(\.active))
        let nl = try XCTUnwrap(Mullvad.countries(list).first { $0.code == "NL" })
        XCTAssertEqual(nl.serverCount, list.usable.filter { $0.location == "nl-ams" }.count)
    }

    func testRelayKeysAreWireGuardKeys() throws {
        let rs = try Mullvad.parse(D(#"""
            {"locations":{"xx-aaa":{"country":"X","city":"A"}},"wireguard":{"relays":[
            {"hostname":"xx-aaa-wg-001","location":"xx-aaa","active":true,"ipv4_addr_in":"1.1.1.1","public_key":"not-a-key","weight":100},
            {"hostname":"xx-aaa-wg-002","location":"xx-aaa","active":true,"ipv4_addr_in":"1.1.1.2","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","weight":1}]}}
            """#))
        XCTAssertEqual(rs.usable.map(\.hostname), ["xx-aaa-wg-002"])
        // Pinned, it is still listed: not gone, so its route tries again once the list is right.
        let pinned = Server(name: "xx-aaa-wg-001", host: "xx-aaa-wg-001", ip: "1.1.1.1", publicKey: "k", load: 0)
        do { _ = try Mullvad.link(rs, Location(provider: "mullvad", pinned: pinned), acct); XCTFail("linked") } catch {
            XCTAssertFalse(error is Catalog.Gone)
        }
        XCTAssertFalse(list.wireguard.relays.isEmpty)
        XCTAssertTrue(list.wireguard.relays.allSatisfy { $0.publicKey.count == 44 && validWgKey($0.publicKey) })
    }

    func testCountryLinkUsesAnActiveRelayInThatCountry() throws {
        let eligible = Set(list.usable.filter { $0.location.hasPrefix("se-") && $0.inCountry }.map(\.hostname))
        let seen = try (1...60).map { wg(try link(Location(provider: "mullvad", countryCode: "SE"), seed: $0)) }
        for (server, p) in seen {
            XCTAssertTrue(eligible.contains(server.host))
            XCTAssertEqual(p.publicKey, server.publicKey)
            XCTAssertEqual(p.endpoint, "\(server.ip):51820")
            XCTAssertEqual(p.address, ["10.66.12.34/32"])
            XCTAssertEqual(p.allowedIps, ["0.0.0.0/0"])
            XCTAssertEqual(p.dns, ["10.64.0.1"])
            XCTAssertEqual(p.privateKey, acct.privateKey)
        }
        XCTAssertFalse(seen.contains { $0.server.host == "se-mma-wg-004" })
    }

    func testCityLinkIncludesRelaysHiddenFromTheCountry() throws {
        let picks = try (1...60).map { wg(try link(Location(provider: "mullvad", countryCode: "SE", region: "se-mma"), seed: $0)).server }
        XCTAssertTrue(picks.allSatisfy { $0.host.hasPrefix("se-mma-") && $0.city == "Malmö" })
        XCTAssertTrue(picks.contains { $0.host == "se-mma-wg-004" })
    }

    func testWeightDecidesThePick() throws {
        let rs = try Mullvad.parse(D(#"""
            {"locations":{"xx-aaa":{"country":"X","city":"A"}},"wireguard":{"relays":[
            {"hostname":"xx-aaa-wg-001","location":"xx-aaa","active":true,"ipv4_addr_in":"1.1.1.1","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","weight":0},
            {"hostname":"xx-aaa-wg-002","location":"xx-aaa","active":true,"ipv4_addr_in":"1.1.1.2","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","weight":100}]}}
            """#))
        for seed in 1...30 as ClosedRange<UInt64> {
            var rng = SeededRNG(seed)
            let l = try Mullvad.link(rs, Location(provider: "mullvad", countryCode: "XX"), acct, using: &rng)
            XCTAssertEqual(wg(l).server.host, "xx-aaa-wg-002")
        }
    }

    func testHugeOrNegativeWeightsNeverTrap() throws {
        let rs = try Mullvad.parse(D(#"""
            {"locations":{"xx-aaa":{"country":"X","city":"A"}},"wireguard":{"relays":[
            {"hostname":"xx-aaa-wg-001","location":"xx-aaa","active":true,"ipv4_addr_in":"1.1.1.1","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","weight":9223372036854775807},
            {"hostname":"xx-aaa-wg-002","location":"xx-aaa","active":true,"ipv4_addr_in":"1.1.1.2","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","weight":9223372036854775807},
            {"hostname":"xx-aaa-wg-003","location":"xx-aaa","active":true,"ipv4_addr_in":"1.1.1.3","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","weight":-9223372036854775808}]}}
            """#))
        XCTAssertEqual(rs.wireguard.relays.map(\.weight), [.max, .max, .min])
        var hosts = Set<String>()
        for seed in 1...40 as ClosedRange<UInt64> {
            var rng = SeededRNG(seed)
            hosts.insert(wg(try Mullvad.link(rs, Location(provider: "mullvad", countryCode: "XX"), acct, using: &rng)).server.host)
        }
        // Both huge weights share the picks; the negative one counts as zero.
        XCTAssertEqual(hosts, ["xx-aaa-wg-001", "xx-aaa-wg-002"])
    }

    func testPinnedServerNeedsNoRelayList() throws {
        let sv = wg(try Mullvad.link(list, Location(provider: "mullvad", countryCode: "NL"), acct)).server
        let l = wg(try Mullvad.link(nil, Location(provider: "mullvad", pinned: sv), acct))
        XCTAssertEqual(l.server, sv)
        XCTAssertEqual(l.peer.endpoint, "\(sv.ip):51820")
    }

    func testUnknownCountryFails() {
        XCTAssertNotNil(thrown { try Mullvad.link(list, Location(provider: "mullvad", countryCode: "ZZ"), acct) })
    }

    func testAccountBlobRoundTrips() throws {
        let blob = try Mullvad.device((201, D(#"{"id":"7e0cb5c6-0a0f-4f4a-9a61-0d2f0f0c0b8e","name":"x","pubkey":"k","ipv4_address":"10.68.1.2/32","ipv6_address":"fc00::2/128","hijack_dns":false,"created":"2026-10-18T00:00:00Z"}"#)), "1234567890123456", "priv")
        XCTAssertEqual(try Mullvad.account(blob), Mullvad.Account(account: "1234567890123456", privateKey: "priv", ipv4Address: "10.68.1.2/32", deviceId: "7e0cb5c6-0a0f-4f4a-9a61-0d2f0f0c0b8e", deviceName: "x"))
    }

    func testOwnedCountriesThroughProvider() async throws {
        let list = self.list
        var mullvad = Mullvad()
        mullvad.catalogue = { list }
        let provider: any Provider = mullvad
        let result = try await provider.freshCountries("", opts: ["owned": "on"])
        XCTAssertEqual(result.countries, Mullvad.countries(list, ownedOnly: true))
        XCTAssertNotEqual(result.countries, Mullvad.countries(list))
    }

    func testCataloguePathFollowsMullvadDisguiseMode() async throws {
        let body = D(#"""
        {"locations":{"al-tia":{"country":"Albania","city":"Tirana"}},"wireguard":{"relays":[
          {"hostname":"al-tia-wg-001","location":"al-tia","ipv4_addr_in":"45.142.26.2",
           "public_key":"ofyfRvMPB0PPIGGItNL+5tNdvTKXuWye5CfjPgPNvQ8=",
           "shadowsocks_extra_addr_in":["45.142.26.12"]}],"shadowsocks_port_ranges":[[51900,51949]]}}
        """#)
        let asked = Mutex<[String]>([])
        var mullvad = Mullvad()
        mullvad.catalogueUsesProxy = { _ in false }
        mullvad.get = { url, headers, credentials in
            XCTAssertTrue(headers.isEmpty)
            XCTAssertFalse(credentials)
            asked.withLock { $0.append(url) }
            return body
        }
        defer { Mullvad.owned.reset() }
        let provider: any Provider = mullvad
        let loc = Location(provider: "mullvad", countryCode: "AL")
        let account = JSON.encode(acct)
        _ = try await provider.connect(loc, account, opts: ["disguise": "on"])
        _ = try await provider.servers(loc, account, limit: 1, opts: ["disguise": "shadowsocks"])
        _ = try await provider.freshCountries(account, opts: ["disguise": "on"])
        _ = try await provider.freshCountries(account, opts: ["disguise": "v2ray"])
        _ = try await provider.servers(loc, account, limit: 1, opts: ["disguise": "off"])
        _ = try await provider.connect(loc, account, opts: [:])
        _ = try await provider.countries(account)

        let app = "https://api.mullvad.net/app/v1/relays"
        let plain = "https://api.mullvad.net/public/relays/wireguard/v2"
        XCTAssertEqual(asked.withLock { $0 }, [app, app, app, plain, plain, plain, plain])
    }

    func testAppCatalogueRetriesAtTheFallbackAddressAndKeepsOwnedRelaysWithoutIngress() async throws {
        let body = D(#"""
        {"locations":{"al-tia":{"country":"Albania","city":"Tirana"}},"wireguard":{"relays":[
          {"hostname":"al-tia-wg-001","location":"al-tia","ipv4_addr_in":"45.142.26.2",
           "public_key":"ofyfRvMPB0PPIGGItNL+5tNdvTKXuWye5CfjPgPNvQ8=","owned":true,
           "shadowsocks_extra_addr_in":["10.9.9.9",false]}],"shadowsocks_port_ranges":[[51900,"51949"],null]}}
        """#)
        let asked = Mutex<[(url: String, host: String?)]>([])
        var p = Mullvad()
        p.catalogueUsesProxy = { _ in false }
        p.get = { url, headers, credentials in
            asked.withLock { $0.append((url, headers["Host"])) }
            XCTAssertFalse(credentials)
            guard headers["Host"] != nil else { throw URLError(.timedOut) }
            return body
        }
        Mullvad.owned.reset()
        defer { Mullvad.owned.reset() }
        let opts = ["disguise": "on", "owned": "on"]
        _ = try await p.freshCountries("", opts: opts)
        _ = try await p.freshCountries("", opts: opts)
        let list = try Mullvad.parse(body)
        let relay = try XCTUnwrap(list.usable.first)
        XCTAssertTrue(Mullvad.ssIngress(relay, list).isEmpty)
        let server = Server(name: relay.hostname, host: relay.hostname, ip: relay.ip, publicKey: relay.publicKey, load: 0)
        XCTAssertTrue(p.suits(server, opts: opts))
        let absent = Server(name: relay.hostname, host: relay.hostname, ip: "45.142.26.3", publicKey: relay.publicKey, load: 0)
        XCTAssertFalse(p.suits(absent, opts: opts))

        let address = "https://45.83.223.196/app/v1/relays"
        let requests = asked.withLock { $0 }
        XCTAssertEqual(requests.map(\.url), ["https://api.mullvad.net/app/v1/relays", address, address])
        XCTAssertEqual(requests.map(\.host), [nil, "api.mullvad.net", "api.mullvad.net"])
    }

    func testCatalogueDropsMalformedIngressMembersWithoutDroppingRelays() throws {
        let list = try Mullvad.parse(D(#"""
        {"locations":{"al-tia":{"country":"Albania","city":"Tirana"}},"wireguard":{"relays":[
          {"hostname":"al-tia-wg-001","location":"al-tia","ipv4_addr_in":"45.142.26.2",
           "public_key":"ofyfRvMPB0PPIGGItNL+5tNdvTKXuWye5CfjPgPNvQ8=",
           "shadowsocks_extra_addr_in":[null,"45.142.26.12",7,{},[],"2a04:27c0:0:e::b002",true]},
          {"hostname":"al-tia-wg-002","location":"al-tia","ipv4_addr_in":"45.142.26.3",
           "public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","shadowsocks_extra_addr_in":"45.142.26.13"}],
          "shadowsocks_port_ranges":[[51900,51949],null,[1],{},[2,3,4],["5",6],[7,7.5],[8,true],[65535,65535]]}}
        """#))
        XCTAssertEqual(list.usable.map(\.hostname), ["al-tia-wg-001", "al-tia-wg-002"])
        XCTAssertEqual(list.usable.map(\.ssExtra), [["45.142.26.12", "2a04:27c0:0:e::b002"], []])
        XCTAssertEqual(list.wireguard.ssRanges, [[51900, 51949], [65535, 65535]])
        for field in ["null", "{}", "true"] {
            let malformed = try Mullvad.parse(D(#"{"wireguard":{"shadowsocks_port_ranges":\#(field)}}"#))
            XCTAssertTrue(malformed.wireguard.ssRanges.isEmpty)
        }
    }

    func testShadowsocksIngressMatchesAndroidGoldenAndKeepsDedicatedOrder() throws {
        let list = try Mullvad.parse(D(#"""
        {"locations":{"al-tia":{"country":"Albania","city":"Tirana"}},"wireguard":{"relays":[
          {"hostname":"al-tia-wg-001","location":"al-tia","ipv4_addr_in":"45.142.26.2",
           "public_key":"ofyfRvMPB0PPIGGItNL+5tNdvTKXuWye5CfjPgPNvQ8=",
           "shadowsocks_extra_addr_in":["45.142.26.12","45.142.26.14","45.142.26.12","45.142.26.2",
                                       "198.18.0.1","10.9.9.9","2a04:27c0:0:e::b002","45.142.26.13"]}],
          "shadowsocks_port_ranges":[[51900,51949]]}}
        """#))
        let result = try Mullvad.ssIngress(XCTUnwrap(list.usable.first), list)
        XCTAssertEqual(result.map(\.ip), ["45.142.26.12", "45.142.26.14", "45.142.26.13"])
        XCTAssertEqual(result.map(\.port), [51942, 51942, 51942])
    }

    func testShadowsocksIngressIndexesTheInclusiveRangeUnionAcrossGaps() {
        let list = Mullvad.RelayList(wireguard: .init(ssRanges: [
            [65535, 65535], [3, 4], [1, 2], [4, 6], [12, 12], [1, 2],
            [0, 1], [-1, 3], [9, 8], [65535, 65536], [1, Int.max]
        ]))
        for (hostname, port) in [("f", 1), ("k", 6), ("g", 12), ("c", 65535), ("münchen", 65535)] {
            let relay = Mullvad.Relay(hostname: hostname, location: "al-tia", ip: "45.142.26.2", publicKey: "")
            let result = Mullvad.ssIngress(relay, list)
            XCTAssertEqual(result.map(\.ip), [relay.ip], hostname)
            XCTAssertEqual(result.map(\.port), [port], hostname)
        }
    }

    func testShadowsocksIngressRejectsSpecialPurposeAddresses() {
        let rejected = [
            "0.5.0.1", "10.9.9.9", "100.64.0.0", "100.127.255.255", "127.1.0.1", "169.254.0.1", "172.16.0.0",
            "172.31.255.255", "192.0.0.1", "192.168.0.1", "192.0.2.1", "198.18.0.1", "198.19.255.255",
            "198.51.100.1", "203.0.113.5", "224.0.0.1", "240.0.0.1", "255.255.255.255",
            "2a04:27c0:0:e::b002", "45.142.026.12", "４５.142.26.12", "relay.example", "45.142.26.12/32"
        ]
        let list = Mullvad.RelayList(wireguard: .init(ssRanges: [[51900, 51949]]))
        let relay = Mullvad.Relay(hostname: "al-tia-wg-001", location: "al-tia", ip: "203.0.113.5", publicKey: "",
                                 ssExtra: rejected + ["45.142.26.12"])
        XCTAssertEqual(Mullvad.ssIngress(relay, list).map(\.ip), ["45.142.26.12"])
        XCTAssertTrue(rejected.allSatisfy { !Mullvad.ssAddress($0) })
        for address in ["100.63.255.255", "100.128.0.0", "172.15.255.255", "172.32.0.0", "192.0.1.0", "198.20.0.0"] {
            XCTAssertTrue(Mullvad.ssAddress(address), address)
        }
        let noDedicated = Mullvad.Relay(hostname: relay.hostname, location: relay.location, ip: relay.ip, publicKey: "")
        XCTAssertTrue(Mullvad.ssIngress(noDedicated, list).isEmpty)
    }

    func testShadowsocksIngressUses443OnlyForDedicatedAddressesWithoutRanges() {
        let list = Mullvad.RelayList(wireguard: .init(ssRanges: [[0, 0], [65536, 65536], [51949, 51900]]))
        let relay = Mullvad.Relay(hostname: "al-tia-wg-001", location: "al-tia", ip: "45.142.26.2", publicKey: "",
                                 ssExtra: ["45.142.26.2", "45.142.26.12", "45.142.26.12", "45.142.26.13"])
        let result = Mullvad.ssIngress(relay, list)
        XCTAssertEqual(result.map(\.ip), ["45.142.26.12", "45.142.26.13"])
        XCTAssertEqual(result.map(\.port), [443, 443])
        let noDedicated = Mullvad.Relay(hostname: relay.hostname, location: relay.location, ip: relay.ip, publicKey: "",
                                       ssExtra: [relay.ip, "10.9.9.9"])
        XCTAssertTrue(Mullvad.ssIngress(noDedicated, list).isEmpty)
        XCTAssertTrue(Mullvad.ssIngress(noDedicated, Mullvad.RelayList()).isEmpty)
    }

    private func retryFixtureRelay(_ hostname: String, ip: String = "192.0.1.40", active: Bool = true,
                                   key: String = Data(repeating: 1, count: 32).base64EncodedString(),
                                   extras: [String] = []) -> Mullvad.Relay {
        .init(hostname: hostname, location: "fixture-region", active: active, ip: ip, publicKey: key, ssExtra: extras)
    }

    private func retryFixtureList(_ relays: [Mullvad.Relay], ranges: [[Int]] = []) -> Mullvad.RelayList {
        .init(locations: ["fixture-region": .init(country: "Test", city: "Fixture")],
              wireguard: .init(relays: relays, ssRanges: ranges))
    }

    func testShadowsocksRetryCandidatesKeepPrimaryAndTaggedOrder() throws {
        let a = "192.0.1.41", b = "192.0.1.42"
        let relay = retryFixtureRelay("g", extras: [a, a, "10.0.0.1", b, "192.0.1.40"])
        let ranges = [[65535, 65535], [3, 4], [1, 2], [4, 6], [12, 12], [1, 2], [0, 9], [65535, 65536]]
        let list = retryFixtureList([relay], ranges: ranges)
        let choices = Mullvad.ssRetryCandidates(relay, list)
        XCTAssertEqual(choices.first, try XCTUnwrap(Mullvad.ssIngress(relay, list).first))
        XCTAssertEqual(choices.map(\.ip), [a, b, a, b, a, b, a, b])
        XCTAssertEqual(choices.map(\.port), [12, 65535, 65535, 1, 1, 2, 2, 3])
        XCTAssertEqual(Set(choices).count, 8)

        let plain = retryFixtureRelay("c")
        let traversable = retryFixtureList([plain], ranges: ranges)
        let wrapped = Mullvad.ssRetryCandidates(plain, traversable)
        XCTAssertEqual(wrapped.first, try XCTUnwrap(Mullvad.ssIngress(plain, traversable).first))
        XCTAssertEqual(wrapped.map(\.ip), Array(repeating: plain.ip, count: 8))
        XCTAssertEqual(wrapped.map(\.port), [65535, 1, 2, 3, 4, 5, 6, 12])
        XCTAssertEqual(Mullvad.ssRetryCandidates(plain, retryFixtureList([plain], ranges: [[1, 1]])),
                       [.init(ip: plain.ip, port: 1)])
    }

    func testShadowsocksRetryCandidatesUseOnlySelectedRelayUsableAddressTier() {
        let addresses = (41...52).map { "192.0.1.\($0)" }
        let relay = retryFixtureRelay("fixture-a", extras: addresses)
        let other = retryFixtureRelay("fixture-b", ip: "192.0.1.61", extras: ["192.0.1.62"])
        let staleRow = retryFixtureRelay("fixture-a", extras: Array(addresses.reversed()))
        let inactive = retryFixtureRelay("inactive", active: false, extras: addresses)
        let badKey = retryFixtureRelay("wrong-key", key: "invalid", extras: addresses)
        let privateAddress = retryFixtureRelay("private", ip: "10.0.0.1", extras: addresses)
        let list = retryFixtureList([relay, other, inactive, badKey, privateAddress], ranges: [[9, 9]])
        let choices = Mullvad.ssRetryCandidates(relay, list)
        XCTAssertEqual(choices.map(\.ip), Array(addresses.prefix(8)))
        XCTAssertEqual(choices.map(\.port), Array(repeating: 9, count: 8))
        XCTAssertEqual(Set(choices).count, 8)
        XCTAssertEqual(Mullvad.ssRetryCandidates(other, list), [.init(ip: "192.0.1.62", port: 9)])
        for unusable in [staleRow, inactive, badKey, privateAddress] {
            XCTAssertTrue(Mullvad.ssRetryCandidates(unusable, list).isEmpty, unusable.hostname)
        }
        XCTAssertTrue(Mullvad.ssRetryCandidates(relay, .init(wireguard: .init(relays: [relay]))).isEmpty)
        XCTAssertTrue(Mullvad.ssRetryCandidates(relay, retryFixtureList([other], ranges: [[9, 9]])).isEmpty)

        let noDedicated = retryFixtureRelay("fixture-c")
        XCTAssertTrue(Mullvad.ssRetryCandidates(noDedicated, retryFixtureList([noDedicated, other])).isEmpty)
    }

    func testShadowsocksRetryCandidatesRespectMalformedOptionalCatalogueMembers() throws {
        let a = "192.0.1.41", b = "192.0.1.42"
        let key = Data(repeating: 1, count: 32).base64EncodedString()
        let list = try Mullvad.parse(D(#"""
        {"locations":{"fixture-region":{"country":"Test","city":"Fixture"}},"wireguard":{"relays":[
          {"hostname":"fixture-a","location":"fixture-region","ipv4_addr_in":"192.0.1.40",
           "public_key":"\#(key)","shadowsocks_extra_addr_in":[null,"\#(a)",7,"\#(a)","198.51.100.1","\#(b)"]}],
          "shadowsocks_port_ranges":[[],[1,0],[1,65536],[1,"2"],[1,2.5],null]}}
        """#))
        let relay = try XCTUnwrap(list.usable.first)
        let choices = Mullvad.ssRetryCandidates(relay, list)
        XCTAssertEqual(choices.first, try XCTUnwrap(Mullvad.ssIngress(relay, list).first))
        XCTAssertEqual(choices.map(\.ip), [a, b, a, b, a, b, a, b])
        XCTAssertEqual(choices.map(\.port), [443, 51820, 51820, 53, 53, 123, 123, 4500])
        XCTAssertEqual(Set(choices).count, 8)

        let single = retryFixtureRelay("fixture-one", extras: [a])
        let defaults = Mullvad.ssRetryCandidates(single, retryFixtureList([single]))
        XCTAssertEqual(defaults, [443, 51820, 53, 123, 4500].map { .init(ip: a, port: $0) })
    }

    func testShadowsocksRetryCandidatesRequireOneInstalledRelay() {
        let relay = retryFixtureRelay("fixture-a", extras: ["192.0.1.41", "192.0.1.42"])
        let other = retryFixtureRelay("fixture-b", ip: "192.0.1.60", extras: ["192.0.1.61"])
        let installed = Server(name: relay.hostname, host: relay.hostname, ip: relay.ip,
                               publicKey: relay.publicKey, load: 0)
        let list = retryFixtureList([relay, other], ranges: [[8, 11]])
        let pairs = Mullvad.ssRetryCandidates(for: installed, in: list)
        XCTAssertEqual(pairs, Mullvad.ssRetryCandidates(relay, list))
        XCTAssertEqual(pairs.count, 8)

        var mismatched = installed
        mismatched.publicKey = Data(repeating: 2, count: 32).base64EncodedString()
        XCTAssertTrue(Mullvad.ssRetryCandidates(for: mismatched, in: list).isEmpty)
        mismatched = installed
        mismatched.ip = other.ip
        XCTAssertTrue(Mullvad.ssRetryCandidates(for: mismatched, in: list).isEmpty)
        mismatched = installed
        mismatched.host = other.hostname
        XCTAssertTrue(Mullvad.ssRetryCandidates(for: mismatched, in: list).isEmpty)

        var ambiguous = relay
        ambiguous.ssExtra = other.ssExtra
        let duplicates = retryFixtureList([relay, ambiguous], ranges: [[8, 11]])
        XCTAssertTrue(Mullvad.ssRetryCandidates(for: installed, in: duplicates).isEmpty)
    }

    func testRateLimitReachesSignInMessage() {
        for error in [thrown { try Mullvad.token((429, Data())) }, thrown { try Mullvad.device((429, Data()), "a", "p") }] {
            XCTAssertEqual(signInFailure(error!, "Mullvad"), "Mullvad is limiting sign-in attempts. Wait a few minutes, then try again.")
        }
    }

    func testRevocationDistinguishesRefusalFromOutage() {
        XCTAssertTrue(Mullvad.revoked(despite: Http.Status(code: 404)))
        XCTAssertFalse(Mullvad.revoked(despite: Http.Status(code: 401)))
        XCTAssertFalse(Mullvad.revoked(despite: Http.Status(code: 403)))
        // An AuthError is a request that wasn't authorised, not proof a device was removed (`revoked` inspects the
        // token call itself for that reason: see `testA401FromTheTokenCallIsNotARevocation`).
        XCTAssertFalse(Mullvad.revoked(despite: AuthError()))
        XCTAssertFalse(Mullvad.revoked(despite: Http.Status(code: 500)))
        XCTAssertFalse(Mullvad.revoked(despite: URLError(.timedOut)))
        // A 404 from the token endpoint is not the device's.
        let token = thrown { try Mullvad.token((404, Data())) }
        XCTAssertFalse(Mullvad.revoked(despite: token!))
        XCTAssertFalse(Mullvad.released(despite: token!))
        // Nor is a 403 from it a refused account: a filter in front of the API can answer that for a healthy one.
        let blocked = thrown { try Mullvad.token((403, Data())) }
        XCTAssertFalse(blocked is AuthError)
        XCTAssertFalse(Mullvad.revoked(despite: blocked!))
    }

    // MARK: Shadowsocks: filter before choosing

    private static let wgKey = "ofyfRvMPB0PPIGGItNL+5tNdvTKXuWye5CfjPgPNvQ8="

    /// Three relays: `nl-ams-wg-001` has a dedicated ingress, `nl-ams-wg-002` (heavy weight) and `se-sto-wg-001` have only
    /// their primary address, which takes Shadowsocks only where the list advertises a port range.
    private func ssList(ranges: Bool, dedicated: Bool = true) throws -> Mullvad.RelayList {
        let extra = dedicated ? #","shadowsocks_extra_addr_in":["45.142.26.12"]"# : ""
        return try Mullvad.parse(D(#"""
        {"locations":{"nl-ams":{"country":"Netherlands","city":"Amsterdam"},"se-sto":{"country":"Sweden","city":"Stockholm"}},"wireguard":{"relays":[
          {"hostname":"nl-ams-wg-001","location":"nl-ams","ipv4_addr_in":"45.142.26.2","public_key":"\#(Self.wgKey)","weight":1\#(extra)},
          {"hostname":"nl-ams-wg-002","location":"nl-ams","ipv4_addr_in":"45.142.26.3","public_key":"\#(Self.wgKey)","weight":1000000},
          {"hostname":"se-sto-wg-001","location":"se-sto","ipv4_addr_in":"45.142.26.4","public_key":"\#(Self.wgKey)","weight":5}],
          "shadowsocks_port_ranges":\#(ranges ? "[[51900,51949]]" : "[]")}}
        """#))
    }

    private func ssProvider(_ list: Mullvad.RelayList) -> Mullvad {
        var provider = Mullvad()
        provider.catalogue = { list }
        return provider
    }

    func testShadowsocksAutomaticSkipsARelayWithoutIngressAndCarriesTheFirstOne() async throws {
        let provider = ssProvider(try ssList(ranges: false))
        defer { Mullvad.owned.reset() }
        let blob = JSON.encode(acct)
        for _ in 0..<30 {
            // The heavy relay has no ingress: whatever the weights, it is never picked.
            let link = try await provider.connect(Location(provider: "mullvad", countryCode: "NL"), blob, opts: ["disguise": "shadowsocks"])
            let (server, peer) = wg(link)
            XCTAssertEqual(server.host, "nl-ams-wg-001")
            XCTAssertEqual(peer.ss, SsHop(server: "45.142.26.12", port: 443, method: "aes-256-gcm", password: "mullvad"))
            XCTAssertEqual(peer.endpoint, "45.142.26.2:51820")
            XCTAssertTrue(peer.hasUsableSsHop)
        }
        // Plain Mullvad is unchanged: the heavy relay is eligible and no hop is attached.
        var plainHosts = Set<String>()
        for _ in 0..<30 {
            let link = try await provider.connect(Location(provider: "mullvad", countryCode: "NL"), blob, opts: [:])
            plainHosts.insert(wg(link).server.host)
            XCTAssertNil(wg(link).peer.ss)
        }
        XCTAssertTrue(plainHosts.contains("nl-ams-wg-002"))
    }

    func testShadowsocksAutomaticWithNoEligibleRelayIsARefusalNotAnOutage() async throws {
        let provider = ssProvider(try ssList(ranges: false))
        defer { Mullvad.owned.reset() }
        do {
            _ = try await provider.connect(Location(provider: "mullvad", countryCode: "SE"), JSON.encode(acct), opts: ["disguise": "on"])
            XCTFail("a country without an ingress must not connect")
        } catch let e as Unsupported {
            XCTAssertTrue(e.localizedDescription.contains("Shadowsocks"))
        }
    }

    func testShadowsocksPrefersADedicatedIngressAmongEligibleRelays() async throws {
        let provider = ssProvider(try ssList(ranges: true))
        defer { Mullvad.owned.reset() }
        let blob = JSON.encode(acct)
        for _ in 0..<40 {
            // The primary-only relay weighs a million to one, yet the dedicated one is always taken.
            let link = try await provider.connect(Location(provider: "mullvad", countryCode: "NL"), blob, opts: ["disguise": "shadowsocks"])
            XCTAssertEqual(wg(link).server.host, "nl-ams-wg-001")
            XCTAssertEqual(wg(link).peer.ss?.server, "45.142.26.12")
        }
        // Without a dedicated relay the primary-only one is eligible: its hop is its own address on the advertised port.
        let only = ssProvider(try ssList(ranges: true, dedicated: false))
        let link = try await only.connect(Location(provider: "mullvad", countryCode: "NL"), blob, opts: ["disguise": "shadowsocks"])
        let hop = try XCTUnwrap(wg(link).peer.ss)
        XCTAssertEqual(hop.server, wg(link).server.ip)
        XCTAssertTrue((51900...51949).contains(hop.port))
    }

    func testShadowsocksCountsAndListedServersAgree() async throws {
        let provider = ssProvider(try ssList(ranges: false))
        defer { Mullvad.owned.reset() }
        let opts = ["disguise": "shadowsocks"]
        let countries = try await provider.freshCountries("", opts: opts).countries
        XCTAssertEqual(countries.map(\.code), ["NL"], "Sweden has no relay with an ingress")
        let nl = try XCTUnwrap(countries.first)
        XCTAssertEqual(nl.serverCount, 1)
        let listed = try await provider.servers(Location(provider: "mullvad", countryCode: "NL"), "", limit: 10, opts: opts)
        XCTAssertEqual(listed.map(\.host), ["nl-ams-wg-001"])
        XCTAssertEqual(listed.count, nl.serverCount)
        let se = try await provider.servers(Location(provider: "mullvad", countryCode: "SE"), "", limit: 10, opts: opts)
        XCTAssertTrue(se.isEmpty)
        // Plain Mullvad lists everything.
        let plain = try await provider.freshCountries("", opts: [:]).countries
        XCTAssertEqual(plain.map(\.code), ["NL", "SE"])
        XCTAssertEqual(plain.first?.serverCount, 2)
        let plainList = try await provider.servers(Location(provider: "mullvad", countryCode: "NL"), "", limit: 10, opts: [:])
        XCTAssertEqual(plainList.count, 2)
    }

    func testShadowsocksPinWithoutAnIngressIsAShadowsocksRefusal() async throws {
        let list = try ssList(ranges: false)
        let provider = ssProvider(list)
        defer { Mullvad.owned.reset() }
        let blob = JSON.encode(acct)
        func pin(_ host: String) throws -> Server {
            let r = try XCTUnwrap(list.usable.first { $0.hostname == host })
            return Server(name: r.hostname, host: r.hostname, ip: r.ip, publicKey: r.publicKey, load: 0)
        }
        let withIngress = try await provider.connect(Location(provider: "mullvad", pinned: pin("nl-ams-wg-001")), blob, opts: ["disguise": "shadowsocks"])
        XCTAssertEqual(wg(withIngress).peer.ss?.server, "45.142.26.12")
        do {
            _ = try await provider.connect(Location(provider: "mullvad", pinned: pin("nl-ams-wg-002")), blob, opts: ["disguise": "shadowsocks"])
            XCTFail("a readable list without an ingress for the pin must refuse")
        } catch let e as Unsupported {
            XCTAssertTrue(e.localizedDescription.contains("Shadowsocks"))
        }
        // The same pin is fine when Disguise is off.
        let plain = try await provider.connect(Location(provider: "mullvad", pinned: pin("nl-ams-wg-002")), blob, opts: [:])
        XCTAssertNil(wg(plain).peer.ss)
    }

    func testShadowsocksPinnedWithAnUnreadableListIsAnOutageNeverAPlainTunnel() async throws {
        let list = try ssList(ranges: false)
        let r = try XCTUnwrap(list.usable.first)
        let pinned = Server(name: r.hostname, host: r.hostname, ip: r.ip, publicKey: r.publicKey, load: 0)
        var down = Mullvad()
        down.catalogue = { throw URLError(.notConnectedToInternet) }
        let blob = JSON.encode(acct)
        do {
            _ = try await down.connect(Location(provider: "mullvad", pinned: pinned), blob, opts: ["disguise": "shadowsocks"])
            XCTFail("no list, no hop: the saved values must not run plain")
        } catch is Unsupported {
            XCTFail("an outage is not a refusal: the cached hop may stand in")
        } catch {}
        // Off, the saved server stands in as before.
        let plain = try await down.connect(Location(provider: "mullvad", pinned: pinned), blob, opts: [:])
        XCTAssertEqual(wg(plain).server, pinned)
        XCTAssertNil(wg(plain).peer.ss)
        // An empty list proves nothing either.
        var empty = Mullvad()
        empty.catalogue = { Mullvad.RelayList() }
        do {
            _ = try await empty.connect(Location(provider: "mullvad", pinned: pinned), blob, opts: ["disguise": "shadowsocks"])
            XCTFail("an empty list has no ingress to offer")
        } catch is Unsupported {
            XCTFail("an empty list is an outage")
        } catch {}
    }

    func testAvailabilityFlagsOfTheWrongTypeMeanUnavailable() throws {
        func relay(_ extra: String) -> String {
            #"{"hostname":"se-got-wg-001","location":"se-got","ipv4_addr_in":"1.2.3.4","public_key":"vOgsnvam/Xc6w8zfQeGcynOr8RMxYzpki3b0EaOkEoI="\#(extra)}"#
        }
        func parsed(_ extra: String) throws -> Mullvad.Relay {
            try XCTUnwrap(Mullvad.parse(D(#"{"locations":{"se-got":{"country":"Sweden","city":"Gothenburg"}},"wireguard":{"relays":[\#(relay(extra))]}}"#)).wireguard.relays.first)
        }
        XCTAssertTrue(try parsed("").active)
        XCTAssertTrue(try parsed(#","active":true"#).active)
        XCTAssertFalse(try parsed(#","active":false"#).active)
        XCTAssertFalse(try parsed(#","active":"true""#).active)
        XCTAssertFalse(try parsed(#","active":1"#).active)
        XCTAssertTrue(try parsed(#","include_in_country":null"#).inCountry)
        XCTAssertFalse(try parsed(#","include_in_country":"yes""#).inCountry)
    }

    func testAnAddressThatIsNotFourNumbersIsNotAnAddress() throws {
        for ip in ["", "x/32", "foo", "::1/128", "1.2.3/32", "01.2.3.4/32", "host.example/32"] {
            let reply = (201, D(#"{"id":"d","name":"n","pubkey":"k","ipv4_address":"\#(ip)"}"#))
            XCTAssertEqual(thrown { try Mullvad.device(reply, "1234567890123456", "p") }?.localizedDescription, "Unexpected reply from Mullvad", ip)
        }
        let keys = WgKeys.Keys(privateKey: "priv", publicKey: "ourpub")
        let bad = D(#"[{"id":"d-2","name":"b","pubkey":"ourpub","ipv4_address":"nonsense"}]"#)
        XCTAssertNotNil(thrown { try Mullvad.adopt(bad, "1234567890123456", keys) })
    }

    /// The real revocation path, with only the network replaced: a 401 from the device lookup must not count as removal.
    func testDeviceLookupRefusedWith401IsNotARevocation() async throws {
        let account = JSON.encode(Mullvad.Account(account: "1111222233334444", privateKey: "k", ipv4Address: "10.0.0.2/32", deviceId: "dev-1"))
        let token = (200, D(#"{"access_token":"t","expiry":"2099-01-01T00:00:00Z"}"#))
        func provider(token: (Int, Data), device: Int) -> Mullvad {
            var p = Mullvad()
            p.post = { _, _, _ in token }
            // The same status check the real request applies, with the flag the code under test passes.
            p.get = { _, _, credentials in try Http.check(device, credentials: credentials); return Data("{}".utf8) }
            return p
        }
        let refused = try await provider(token: token, device: 401).revoked(account)
        XCTAssertFalse(refused)
        let outage = try await provider(token: token, device: 500).revoked(account)
        XCTAssertFalse(outage)
        let present = try await provider(token: token, device: 200).revoked(account)
        XCTAssertFalse(present)
        let removed = try await provider(token: token, device: 404).revoked(account)
        XCTAssertTrue(removed)
        // The token call's own refusal is a real one.
        let gone = try await provider(token: (400, D(#"{"code":"INVALID_ACCOUNT"}"#)), device: 200).revoked(account)
        XCTAssertTrue(gone)
    }

    /// The token call's own failure says nothing about this Mac: a 401 above all (a proxy, a captive portal or a body
    /// stripped on the way), and a 404 that is the token endpoint's, not the device's (Android a2bd373/7f9d6ec).
    /// Signing out on one of those would end a healthy VPN mid-session with "Sign in again".
    func testA401FromTheTokenCallIsNotARevocation() async throws {
        let account = JSON.encode(Mullvad.Account(account: "1000200030004000", privateKey: "k", ipv4Address: "10.0.0.2/32", deviceId: "dev-1"))
        for token in [(401, Data()), (404, Data()), (429, Data()), (500, D("not json"))] {
            var p = Mullvad()
            p.post = { _, _, _ in token }
            // The device is there: only a token answer is under test here.
            p.get = { _, _, credentials in try Http.check(200, credentials: credentials); return Data("{}".utf8) }
            let revoked = try await p.revoked(account)
            XCTAssertFalse(revoked, "HTTP \(token.0) from the token call is not a removal")
        }
    }

    func testSignOutOfAnAccountMullvadNoLongerKnowsIsReleased() async throws {
        let account = JSON.encode(Mullvad.Account(account: "5555666677778888", privateKey: "k", ipv4Address: "10.0.0.2/32", deviceId: "dev-1"))
        XCTAssertTrue(Mullvad.accountGone((400, D(#"{"code":"INVALID_ACCOUNT","error":"x"}"#))))
        XCTAssertFalse(Mullvad.accountGone((401, Data())))
        XCTAssertFalse(Mullvad.accountGone((500, D("INVALID_ACCOUNT"))))
        var p = Mullvad()
        p.post = { _, _, _ in (400, Data(#"{"code":"INVALID_ACCOUNT","error":"x"}"#.utf8)) }
        let released = await p.signOut(account)
        XCTAssertTrue(released)
        p.post = { _, _, _ in (500, Data()) }
        let outage = await p.signOut(account)
        XCTAssertFalse(outage)
    }

    func testOneAccessTokenServesTheProviderPage() async throws {
        let account = JSON.encode(Mullvad.Account(account: "9999000011112222", privateKey: "k", ipv4Address: "10.0.0.2/32", deviceId: "dev-1"))
        let calls = Counter()
        var p = Mullvad()
        p.post = { _, _, _ in calls.bump(); return (200, Data(#"{"access_token":"t","expiry":"2099-01-01T00:00:00Z"}"#.utf8)) }
        p.get = { url, _, _ in
            Data(url.hasSuffix("/me") ? #"{"expiry":"2099-01-01T00:00:00Z"}"#.utf8 : #"[{"id":"dev-1","name":"calm fox","pubkey":"k","ipv4_address":"10.0.0.2/32"}]"#.utf8)
        }
        _ = try await p.plan(account)
        _ = try await p.device(account)
        _ = try await p.deviceCount(account)
        XCTAssertEqual(calls.count, 1)
        // A token about to expire is not kept.
        let short = Mullvad.TokenCache()
        short.keep("t", until: Date().addingTimeInterval(30), "a")
        XCTAssertNil(short.token("a"))
        short.keep("t", until: Date().addingTimeInterval(3600), "a")
        XCTAssertEqual(short.token("a"), "t")
        short.forget("a")
        XCTAssertNil(short.token("a"))
    }

    func testAnAlreadyRemovedDeviceCountsAsReleased() {
        XCTAssertTrue(Mullvad.released(despite: Http.Status(code: 404)))
        XCTAssertFalse(Mullvad.released(despite: Http.Status(code: 500)))
        XCTAssertFalse(Mullvad.released(despite: AuthError()))
        XCTAssertFalse(Mullvad.released(despite: URLError(.timedOut)))
    }

    func testTokenAndDeviceErrors() throws {
        XCTAssertEqual(try Mullvad.token((200, D(#"{"access_token":"tok","expiry":"2026-10-19T00:00:00Z"}"#))), "tok")
        for r in [(400, D(#"{"code":"INVALID_ACCOUNT","error":"Bad account number"}"#)), (401, Data())] {
            XCTAssertTrue(thrown { try Mullvad.token(r) } is AuthError)
        }
        let max = thrown { try Mullvad.device((400, D(#"{"code":"MAX_DEVICES_REACHED","error":"x"}"#)), "1", "p") }
        XCTAssertTrue(max is AuthError)
        XCTAssertEqual(max?.localizedDescription, "All 5 Mullvad devices are in use. Sign out another device, then try again.")
        XCTAssertEqual((max as? AuthError)?.url, "https://mullvad.net/account/devices")
        let server = thrown { try Mullvad.device((500, Data()), "1", "p") }
        XCTAssertNotNil(server)
        XCTAssertFalse(server is AuthError)
    }

    func testLostRegistrationReplyIsReconciledByPublicKey() throws {
        let keys = WgKeys.Keys(privateKey: "priv", publicKey: "ourpub")
        let devices = D(#"[{"id":"d-1","name":"a","pubkey":"other","ipv4_address":"10.68.0.1/32"},{"id":"d-2","name":"b","pubkey":"ourpub","ipv4_address":"10.68.0.2/32","hijack_dns":false}]"#)
        let blob = try XCTUnwrap(try Mullvad.adopt(devices, "1234567890123456", keys))
        XCTAssertEqual(try Mullvad.account(blob), Mullvad.Account(account: "1234567890123456", privateKey: "priv", ipv4Address: "10.68.0.2/32", deviceId: "d-2", deviceName: "b"))
        XCTAssertNil(try Mullvad.adopt(D("[]"), "1234567890123456", keys))
        XCTAssertNil(try Mullvad.adopt(devices, "1234567890123456", WgKeys.Keys(privateKey: "p", publicKey: "unknown")))
    }

    /// A registration POST that never answered keeps its own reason: nothing proves a slot was taken, so the sign-in
    /// must not claim one was, and must not read as a refusal (which blocks every Mullvad route until a new sign-in).
    func testASignInThatNeverGotAReplyStillSaysWhyItFailed() async throws {
        var p = Mullvad()
        p.post = { url, _, _ in
            guard url.hasSuffix("/auth/v1/token") else { throw URLError(.cannotFindHost) }
            return (200, Data(#"{"access_token":"t","expiry":"2099-01-01T00:00:00Z"}"#.utf8))
        }
        p.get = { _, _, _ in throw URLError(.cannotFindHost) }
        do { _ = try await p.signIn(["account": "2222333344445555"]); XCTFail("signed in without a reply") }
        catch {
            XCTAssertTrue(error is URLError, "\(error)")
            XCTAssertFalse(error is AuthError)
        }
    }

    /// The API's name doesn't answer on this network: the same request is made at the fallback address, with the name in
    /// `Host` (Mullvad's edge routes on it) and its certificate checked against that name (Android 485d131, H5).
    func testTheApiIsRetriedAtTheFallbackAddressWhenItsNameDoesNotResolve() async throws {
        /// Every URL asked, and the headers it carried, from inside the test.
        final class Asked: @unchecked Sendable {
            private let lock = NSLock()
            private var seen: [(url: String, headers: [String: String])] = []
            func add(_ url: String, _ headers: [String: String]) { lock.lock(); seen.append((url, headers)); lock.unlock() }
            var list: [(url: String, headers: [String: String])] { lock.lock(); defer { lock.unlock() }; return seen }
        }
        let account = JSON.encode(Mullvad.Account(account: "7777888899990000", privateKey: "k", ipv4Address: "10.0.0.2/32", deviceId: "dev-1"))
        let asked = Asked()
        var p = Mullvad()
        // The name never resolves; the address answers as the API does.
        p.post = { url, _, headers in
            asked.add(url, headers)
            guard !url.hasPrefix("https://api.mullvad.net/") else { throw URLError(.cannotFindHost) }
            return (200, Data(#"{"access_token":"t","expiry":"2099-01-01T00:00:00Z"}"#.utf8))
        }
        p.get = { url, headers, _ in
            asked.add(url, headers)
            guard !url.hasPrefix("https://api.mullvad.net/") else { throw URLError(.cannotFindHost) }
            return Data(#"{"expiry":"2099-01-01T00:00:00Z"}"#.utf8)
        }
        // The provider page: a token request and an account request, neither of which the name can answer.
        let paid = try await p.plan(account)
        XCTAssertTrue(paid?.hasPrefix("Paid until") ?? false, "\(paid ?? "nil")")
        let atAddress = asked.list.filter { $0.url.hasPrefix("https://45.83.223.196/") }
        XCTAssertEqual(atAddress.count, 2, "\(asked.list.map(\.url))")
        // What the certificate is checked against, and the token that authorises the request, both survive the rewrite.
        XCTAssertEqual(atAddress.map { $0.headers["Host"] }, ["api.mullvad.net", "api.mullvad.net"])
        XCTAssertEqual(atAddress.map(\.url), ["https://45.83.223.196/auth/v1/token", "https://45.83.223.196/accounts/v1/accounts/me"])
        XCTAssertEqual(atAddress.last?.headers["Authorization"], "Bearer t")
    }

    /// A second operation on the same network doesn't pay again for the name that doesn't answer: the transport that
    /// worked is tried first while it is fresh (L04-4, Android e863406).
    func testASecondCallDoesNotPayForTheFallingNameAgain() async throws {
        /// How often the name was asked, from inside the test.
        final class Tries: @unchecked Sendable {
            private let lock = NSLock()
            private var n = 0
            func byName() { lock.lock(); n += 1; lock.unlock() }
            var count: Int { lock.lock(); defer { lock.unlock() }; return n }
        }
        let account = JSON.encode(Mullvad.Account(account: "1212343456567878", privateKey: "k", ipv4Address: "10.0.0.2/32", deviceId: "dev-1"))
        let tries = Tries()
        var p = Mullvad()
        // The name never resolves; the address answers.
        p.post = { url, _, _ in
            guard !url.hasPrefix("https://api.mullvad.net/") else { tries.byName(); throw URLError(.cannotFindHost) }
            return (200, Data(#"{"access_token":"t","expiry":"2099-01-01T00:00:00Z"}"#.utf8))
        }
        p.get = { url, _, _ in
            guard !url.hasPrefix("https://api.mullvad.net/") else { tries.byName(); throw URLError(.cannotFindHost) }
            return Data("[]".utf8)
        }
        _ = try await p.revoked(account)
        XCTAssertEqual(tries.count, 1)
        _ = try await p.revoked(account)
        XCTAssertEqual(tries.count, 1, "the second call paid for the falling name again")
    }

    /// Mullvad answering "no" is not a network that blocks it: a status never moves the request to the address
    /// (Android's `aRealApiErrorDoesNotSwitchAddresses`), and the message stays the one it was.
    func testAnHttpErrorDoesNotSwitchAddresses() async throws {
        /// Every URL asked, from inside the test.
        final class Asked: @unchecked Sendable {
            private let lock = NSLock()
            private var urls: [String] = []
            func add(_ url: String) { lock.lock(); urls.append(url); lock.unlock() }
            var list: [String] { lock.lock(); defer { lock.unlock() }; return urls }
        }
        let account = JSON.encode(Mullvad.Account(account: "3434565678789001", privateKey: "k", ipv4Address: "10.0.0.2/32", deviceId: "dev-1"))
        let asked = Asked()
        var p = Mullvad()
        p.post = { url, _, _ in asked.add(url); return (500, Data()) }
        p.get = { url, _, _ in asked.add(url); return Data() }
        var failure: Error?
        do { _ = try await p.plan(account) } catch { failure = error }
        XCTAssertEqual(failure?.localizedDescription, "Mullvad answered with an error (HTTP 500). Try again later.")
        XCTAssertEqual(asked.list, ["https://api.mullvad.net/auth/v1/token"])
    }

    func testHttpResponsesKeepTheTransportHint() async {
        defer { Mullvad.transport.forget() }
        for (status, credentials) in [(401, true), (401, false), (500, false)] {
            Mullvad.transport.keep()
            var asked: [String] = []
            do {
                try await Mullvad.retried("/accounts/v1/devices", [:]) { url, _ in
                    asked.append(url)
                    try Http.check(status, credentials: credentials)
                }
                XCTFail("Expected HTTP \(status) to throw")
            } catch {
                if credentials { XCTAssertTrue(error is AuthError) }
                else { XCTAssertEqual((error as? Http.Status)?.code, status) }
            }
            XCTAssertEqual(asked, ["https://45.83.223.196/accounts/v1/devices"])
            XCTAssertTrue(Mullvad.transport.fresh(), "HTTP \(status)")
        }
    }

    func testProxiedHostnameNeverUsesTheFallbackAddress() async {
        for (warmHint, proxyInitiallyActive) in [(false, true), (true, true), (false, false)] {
            if warmHint { Mullvad.transport.keep() } else { Mullvad.transport.forget() }
            var asked: [String] = []
            do {
                try await Mullvad.retried("/auth/v1/token", [:], usesProxy: { url in
                    XCTAssertEqual(url.host, "api.mullvad.net")
                    return proxyInitiallyActive || !asked.isEmpty
                }) { url, _ in
                    asked.append(url)
                    throw URLError(.cannotConnectToHost)
                }
                XCTFail("Expected the hostname's transport error")
            } catch {
                XCTAssertEqual((error as? URLError)?.code, .cannotConnectToHost)
            }
            XCTAssertEqual(asked, ["https://api.mullvad.net/auth/v1/token"])
        }
    }

    func testRelayListTimeoutCanUseTheFallbackAddress() async throws {
        var asked: [String] = []
        let body = try await Mullvad.retried("/public/relays/wireguard/v2", [:], retryTimeout: true, usesProxy: { _ in false }) { url, headers in
            asked.append(url)
            guard headers["Host"] != nil else { throw URLError(.timedOut) }
            return Data("relays".utf8)
        }
        XCTAssertEqual(body, Data("relays".utf8))
        XCTAssertEqual(asked, ["https://api.mullvad.net/public/relays/wireguard/v2", "https://45.83.223.196/public/relays/wireguard/v2"])
    }

    func testProxyAuthenticationUsesDefaultHandling() async throws {
        final class Sender: NSObject, URLAuthenticationChallengeSender {
            func use(_ credential: URLCredential, for challenge: URLAuthenticationChallenge) {}
            func continueWithoutCredential(for challenge: URLAuthenticationChallenge) {}
            func cancel(_ challenge: URLAuthenticationChallenge) {}
        }
        let session = Http.session
        let task = session.dataTask(with: try XCTUnwrap(URL(string: "https://example.test/")))
        defer { task.cancel() }
        let space = URLProtectionSpace(proxyHost: "proxy.example.test", port: 8080, type: NSURLProtectionSpaceHTTPSProxy,
                                       realm: nil, authenticationMethod: NSURLAuthenticationMethodHTTPBasic)
        let challenge = URLAuthenticationChallenge(protectionSpace: space, proposedCredential: nil, previousFailureCount: 0,
                                                   failureResponse: nil, error: nil, sender: Sender())
        let (disposition, credential) = await Http.Name(host: "api.mullvad.net").urlSession(session, task: task, didReceive: challenge)
        XCTAssertEqual(disposition, .performDefaultHandling)
        XCTAssertNil(credential)
    }

    /// With neither the name nor the address reachable the sign-in keeps the network's own reason: it must not read as
    /// a refusal, which would block every Mullvad route until a new sign-in.
    func testBothAddressesFailingKeepsTheSignInError() async throws {
        var p = Mullvad()
        p.post = { _, _, _ in throw URLError(.cannotFindHost) }
        p.get = { _, _, _ in throw URLError(.cannotFindHost) }
        do {
            _ = try await p.signIn(["account": "2323454567678989"])
            XCTFail("signed in with no network at all")
        } catch {
            XCTAssertTrue(error is URLError, "\(error)")
            XCTAssertFalse(error is AuthError)
        }
    }

    /// A timeout is not "never reached": the request may have registered the device, and a second registration would
    /// cost the user a slot. Only the name is asked.
    func testATimeoutNeverMovesTheRegistrationToTheSecondAddress() async throws {
        /// Every URL asked, from inside the test.
        final class Asked: @unchecked Sendable {
            private let lock = NSLock()
            private var urls: [String] = []
            func add(_ url: String) { lock.lock(); urls.append(url); lock.unlock() }
            var list: [String] { lock.lock(); defer { lock.unlock() }; return urls }
        }
        let asked = Asked()
        var p = Mullvad()
        p.post = { url, _, _ in
            asked.add(url)
            guard url.hasSuffix("/auth/v1/token") else { throw URLError(.timedOut) }
            return (200, Data(#"{"access_token":"t","expiry":"2099-01-01T00:00:00Z"}"#.utf8))
        }
        p.get = { _, _, _ in throw URLError(.timedOut) }
        p.remove = { _, _ in throw URLError(.timedOut) }
        _ = try? await p.signIn(["account": "9090909090909090"])
        // The token and the registration are the only posts; the registration is asked once, by name.
        XCTAssertEqual(asked.list.filter { $0.hasSuffix("/accounts/v1/devices") }, ["https://api.mullvad.net/accounts/v1/devices"])
    }

    func testExpiredAddressHintReturnsTheNextRequestToTheHostname() async throws {
        let path = "/auth/v1/token"
        let now = Date()
        Mullvad.transport.keep(now: now)
        let address = try await Mullvad.retried(path, [:], usesProxy: { _ in false }) { url, headers in
            XCTAssertEqual(headers["Host"], "api.mullvad.net")
            return url
        }
        XCTAssertEqual(address, "https://45.83.223.196\(path)")
        Mullvad.transport.keep(now: now.addingTimeInterval(-301))
        let name = try await Mullvad.retried(path, [:], usesProxy: { _ in false }) { url, headers in
            XCTAssertNil(headers["Host"])
            return url
        }
        XCTAssertEqual(name, "https://api.mullvad.net\(path)")
    }

    func testAddressFirstRegistrationTimeoutIsNotRetriedByName() async throws {
        actor Posts {
            var urls: [String] = []
            func post(_ url: String) throws -> Data {
                urls.append(url)
                throw URLError(.timedOut)
            }
        }
        Mullvad.transport.keep()
        let posts = Posts()
        do {
            _ = try await Mullvad.retried("/accounts/v1/devices", [:], usesProxy: { _ in false }) { url, headers in
                XCTAssertEqual(headers["Host"], "api.mullvad.net")
                return try await posts.post(url)
            }
            XCTFail("Expected the first POST's timeout")
        } catch {
            XCTAssertEqual((error as? URLError)?.code, .timedOut)
        }
        let urls = await posts.urls
        XCTAssertEqual(urls, ["https://45.83.223.196/accounts/v1/devices"])
    }

    /// Once the same chain is trusted, only the DNS name in its leaf certificate should pass.
    func testTheFallbackTrustsTheSystemRootsAndNoOthers() throws {
        let leaf = try XCTUnwrap(SecCertificateCreateWithData(nil, Fixture.data("mullvad-test-leaf.der") as CFData))
        let root = try XCTUnwrap(SecCertificateCreateWithData(nil, Fixture.data("mullvad-test-root.der") as CFData))
        var trust: SecTrust?
        let policy = SecPolicyCreateSSL(true, "api.mullvad.net" as CFString)
        XCTAssertEqual(SecTrustCreateWithCertificates([leaf, root] as CFArray, policy, &trust), errSecSuccess)
        let made = try XCTUnwrap(trust)
        let fixtureDate = Date(timeIntervalSince1970: 1_796_688_000) // 2026-12-08, within the fixture's validity.
        XCTAssertEqual(SecTrustSetVerifyDate(made, fixtureDate as CFDate), errSecSuccess)
        XCTAssertFalse(Http.Name.accepts(made, "api.mullvad.net"))
        XCTAssertEqual(SecTrustSetAnchorCertificates(made, [root] as CFArray), errSecSuccess)
        XCTAssertEqual(SecTrustSetAnchorCertificatesOnly(made, true), errSecSuccess)
        XCTAssertTrue(Http.Name.accepts(made, "api.mullvad.net"))
        XCTAssertFalse(Http.Name.accepts(made, "other.example.test"))
        XCTAssertNil(Http.naming(["Host": "api.mullvad.net"], try XCTUnwrap(URL(string: "https://api.mullvad.net/x"))),
                     "a request that dials the name needs no second check")
        XCTAssertNotNil(Http.naming(["Host": "api.mullvad.net"], try XCTUnwrap(URL(string: "https://45.83.223.196/x"))))
    }

    func testAddressFallbackAttachesItsNameDelegateToPostAndGetTasks() async throws {
        // Keep both HTTPS tasks in flight before accepting TLS. This makes their actual task delegates observable
        // without adding a test CA to the keychain or making any requests outside loopback.
        let socketFD = socket(AF_INET, SOCK_STREAM, 0)
        guard socketFD >= 0 else { throw Fail("Could not open loopback socket") }
        defer { close(socketFD) }
        var address = sockaddr_in(sin_len: UInt8(MemoryLayout<sockaddr_in>.size), sin_family: sa_family_t(AF_INET),
                                  sin_port: 0, sin_addr: in_addr(s_addr: inet_addr("127.0.0.1")),
                                  sin_zero: (0, 0, 0, 0, 0, 0, 0, 0))
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        try withUnsafeMutablePointer(to: &address) {
            try $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { addr in
                guard Darwin.bind(socketFD, addr, length) == 0, listen(socketFD, 2) == 0,
                      getsockname(socketFD, addr, &length) == 0 else { throw Fail("Could not listen on loopback") }
            }
        }
        let port = UInt16(bigEndian: address.sin_port)
        let name = "api.mullvad.net"
        let url = "https://127.0.0.1:\(port)/\(UUID().uuidString)"
        let post = Task { try await postJSONRaw(url, "{}", headers: ["Host": name]) }
        let get = Task { try await Http.get(url, headers: ["Host": name]) }
        defer { post.cancel(); get.cancel() }

        for (session, method) in [(rawSession, "POST"), (Http.session, "GET")] {
            let deadline = ContinuousClock.now.advanced(by: .seconds(2))
            var observed: URLSessionTask?
            while observed == nil && ContinuousClock.now < deadline {
                observed = await session.allTasks.first { $0.originalRequest?.url?.absoluteString == url }
                if observed == nil { try await Task.sleep(for: .milliseconds(10)) }
            }
            let task = try XCTUnwrap(observed, method)
            XCTAssertEqual(task.originalRequest?.httpMethod, method)
            XCTAssertEqual((task.delegate as? Http.Name)?.host, name, method)
        }
        post.cancel()
        get.cancel()
        _ = await post.result
        _ = await get.result
    }

    /// A 201 whose reply can't be used still names the device it made: its slot is given back rather than stranded, and
    /// a 404 on the delete counts as free, the rule sign-out's release uses (Android 09cdf0d, L04-3).
    func testAnUnusableRegistrationReplyReleasesTheSlotItMade() async throws {
        /// The devices a provider deleted, from inside the test.
        final class Deleted: @unchecked Sendable {
            private let lock = NSLock()
            private var urls: [String] = []
            func add(_ url: String) { lock.lock(); urls.append(url); lock.unlock() }
            var list: [String] { lock.lock(); defer { lock.unlock() }; return urls }
        }
        // Once with a delete that works, once with the device already gone.
        for freed in [true, false] {
            var p = Mullvad()
            p.post = { url, _, _ in
                guard url.hasSuffix("/auth/v1/token") else {
                    return (201, Data(#"{"id":"d-9","pubkey":"k","ipv4_address":"nonsense"}"#.utf8))
                }
                return (200, Data(#"{"access_token":"t","expiry":"2099-01-01T00:00:00Z"}"#.utf8))
            }
            // The device list can't hand the registration back.
            p.get = { _, _, _ in throw URLError(.cannotFindHost) }
            let deleted = Deleted()
            p.remove = { url, _ in
                deleted.add(url)
                if freed { return Data() }
                throw Http.Status(code: 404)
            }
            var failure: Error?
            do { _ = try await p.signIn(["account": "3000400050006000"]) } catch { failure = error }
            // The slot is free, so the reason the reply couldn't be used stands as it was.
            XCTAssertEqual(failure?.localizedDescription, "Unexpected reply from Mullvad", "freed: \(freed)")
            XCTAssertEqual(deleted.list.map { $0.hasSuffix("/accounts/v1/devices/d-9") }, [true], "freed: \(freed)")
        }
    }

    /// The device can't be freed either: the sign-in says the slot may still be taken and where to remove it, and never
    /// quotes the reply.
    func testAFailedReleaseSaysTheSlotMayBeTaken() async throws {
        var p = Mullvad()
        p.post = { url, _, _ in
            guard url.hasSuffix("/auth/v1/token") else {
                return (201, Data(#"{"id":"d-9","pubkey":"k","ipv4_address":"nonsense"}"#.utf8))
            }
            return (200, Data(#"{"access_token":"t","expiry":"2099-01-01T00:00:00Z"}"#.utf8))
        }
        p.get = { _, _, _ in throw URLError(.cannotFindHost) }
        p.remove = { _, _ in throw URLError(.cannotConnectToHost) }
        var failure: Error?
        do { _ = try await p.signIn(["account": "4000500060007000"]) } catch { failure = error }
        let auth = try XCTUnwrap(failure as? AuthError, "\(String(describing: failure))")
        XCTAssertEqual(auth.url, "https://mullvad.net/account/devices")
        XCTAssertTrue(auth.localizedDescription.contains("couldn't be used"), auth.localizedDescription)
        XCTAssertFalse(auth.localizedDescription.contains("nonsense"), "the reply must not be quoted")
    }

    /// A 201 whose reply names no device this Mac can read (a reply cut short, or one without an id), with the device
    /// list unreadable too: Mullvad made a device that can't be named, so the sign-in says the slot may be taken and
    /// where to remove it, rather than quoting the reply (B09 review 1). Nothing was named, so no DELETE is sent.
    func testAReplyWithNoUsableIdStillSaysTheSlotMayBeTaken() async throws {
        var p = Mullvad()
        p.post = { url, _, _ in
            guard url.hasSuffix("/auth/v1/token") else { return (201, D(#"{"pubkey":"k","ipv4_address":"nonsense"}"#)) }
            return (200, D(#"{"access_token":"t","expiry":"2099-01-01T00:00:00Z"}"#))
        }
        p.get = { _, _, _ in throw URLError(.cannotFindHost) }
        p.remove = { url, _ in
            XCTFail("nothing was named to delete: \(url)")
            return Data()
        }
        var failure: Error?
        do { _ = try await p.signIn(["account": "5000600070008000"]) } catch { failure = error }
        let auth = try XCTUnwrap(failure as? AuthError, "\(String(describing: failure))")
        XCTAssertEqual(auth.url, "https://mullvad.net/account/devices")
        XCTAssertTrue(auth.localizedDescription.contains("couldn't be used"), auth.localizedDescription)
    }

    func testParseFailuresDoNotQuoteTheReply() {
        let bad = D(#"{"access_token": SECRET-TOKEN"#)
        let failures: [() throws -> Any] = [
            { try Mullvad.token((200, bad)) }, { try Mullvad.device((201, bad), "1", "p") },
            { try Mullvad.account(#"{"account":"SECRET-ACCT" "#) }, { try Mullvad.parse(D("SECRET-LIST")) },
        ]
        for f in failures {
            let e = thrown { try f() }
            XCTAssertNotNil(e)
            XCTAssertFalse(e?.localizedDescription.contains("SECRET") ?? true)
        }
    }

    func testBadAccountNumberIsRejectedBeforeAnyRequest() async {
        for bad in ["", "1234", "12345678901234567", "abcd1234abcd1234"] {
            do { _ = try await Mullvad().signIn(["account": bad]); XCTFail("accepted \(bad)") } catch {
                XCTAssertEqual(error.localizedDescription, "A Mullvad account number has 16 digits")
            }
        }
    }
}

extension MullvadTests {
    func testBlockingCategoriesAndPorts() throws {
        let p = Mullvad()
        XCTAssertEqual(p.blockingDns { _ in nil }, "100.64.0.7")
        XCTAssertEqual(p.blockingDns { ["adult", "social"].contains($0) ? "on" : "off" }, "100.64.0.47")
        XCTAssertEqual(p.blockingDns { _ in "on" }, "100.64.0.63")
        let list = try Mullvad.parse(Fixture.data("mullvad_relays.json"))
        let a = Mullvad.Account(account: "1", privateKey: "k", ipv4Address: "10.0.0.1/32", deviceId: "d")
        guard case .wg(_, _, let ports, _) = try Mullvad.link(list, Location(provider: "mullvad", countryCode: "NL"), a) else { return XCTFail() }
        XCTAssertEqual(ports, [51820, 53, 123, 4500])
        XCTAssertEqual(p.linkOptions.map(\.key), ["adult", "gambling", "social", "owned", "port", "disguise"])
    }

    /// A list read anywhere decides which kept servers suit "owned servers only": unknown or rented ones don't.
    func testOwnedSetFromAnyListReadDecidesWhatSuits() async throws {
        let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        func body(owned: Bool) -> Data {
            Data(#"{"locations":{"xx-aaa":{"country":"X","city":"A"}},"wireguard":{"relays":[{"hostname":"one","location":"xx-aaa","ipv4_addr_in":"1.1.1.1","public_key":"\#(key)","owned":\#(owned)}]}}"#.utf8)
        }
        let server = Server(name: "one", host: "one", ip: "1.1.1.1", publicKey: key, load: 0)
        Mullvad.owned.reset()
        var p = Mullvad()
        XCTAssertTrue(p.suits(server, opts: [:]))
        // No list read yet this launch: kept as before (turning the option on re-picks anyway).
        XCTAssertTrue(p.suits(server, opts: ["owned": "on"]), "no list read yet")
        for owned in [true, false] {
            let list = try Mullvad.parse(body(owned: owned))
            p.catalogue = { list }
            _ = try await p.freshCountries("", opts: [:])
            XCTAssertEqual(p.suits(server, opts: ["owned": "on"]), owned)
            XCTAssertTrue(p.suits(server, opts: [:]))
        }
        Mullvad.owned.reset()
    }

    func testOwnedFilterAndLegacyAccount() throws {
        let body = Data(#"{"locations":{"xx-aaa":{"country":"X","city":"A"}},"wireguard":{"relays":[{"hostname":"owned","location":"xx-aaa","ipv4_addr_in":"1.1.1.1","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","owned":true},{"hostname":"rented","location":"xx-aaa","ipv4_addr_in":"1.1.1.2","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","owned":false}]}}"#.utf8)
        let list = try Mullvad.parse(body)
        XCTAssertEqual(Mullvad.countries(list, ownedOnly: true).first?.serverCount, 1)
        XCTAssertEqual(list.match(Location(provider: "mullvad"), ownedOnly: true).map(\.hostname), ["owned"])
        let rented = Server(name: "rented", host: "rented", ip: "1.1.1.2", publicKey: "k", load: 0)
        let account = Mullvad.Account(account: "1", privateKey: "k", ipv4Address: "10.0.0.1/32", deviceId: "d")
        XCTAssertEqual(try Mullvad.link(list, Location(provider: "mullvad", pinned: rented), account, ownedOnly: true).server.host, "rented")
        let old = try Mullvad.account(#"{"account":"1","privateKey":"k","ipv4Address":"10.0.0.1/32","deviceId":"d"}"#)
        XCTAssertNil(old.deviceName)
        XCTAssertEqual(try Mullvad.expiry(Data(#"{"expiry":"2026-11-22T08:00:00Z"}"#.utf8), now: Date(timeIntervalSince1970: 0)), "Paid until 22 Nov 2026")
        XCTAssertEqual(try Mullvad.expiry(Data(#"{"expiry":"2026-11-22T08:00:00.123Z"}"#.utf8), now: Date(timeIntervalSince1970: 0)), "Paid until 22 Nov 2026")
    }
}

private final class Counter: @unchecked Sendable {
    private let lock = NSLock()
    private var n = 0
    func bump() { lock.lock(); n += 1; lock.unlock() }
    var count: Int { lock.lock(); defer { lock.unlock() }; return n }
}

/// Mullvad Disguise (Shadowsocks), D4: the toggle, the words for an installed route, and the setup format that keeps an
/// older build from reading a Shadowsocks setup as plain WireGuard.
final class MullvadShadowsocksUiAndFormatTests: XCTestCase {
    /// The newest format 1.4.2 reads. Its decoder refuses `version > 7` (`Setup.Newer`) and a backup the same way
    /// (`Backup.read`), both before anything is read in part, so the file is neither copied as ".bad" nor written over.
    private let v142 = 7
    private let hop = SsHop(server: "149.22.83.102", port: 8388, method: "aes-256-gcm", password: "test-password")
    private let server = Server(name: "se1", host: "se1.example", ip: "203.0.113.10", publicKey: "pub", load: 0)

    private func route(_ id: String, _ provider: String = "mullvad") -> Route {
        Route(id: id, loc: Location(provider: provider, countryCode: "SE"))
    }
    private func peer(ss: SsHop? = nil, vmess: Vmess? = nil) -> WgPeer {
        var p = WgPeer(name: "se1", privateKey: "priv", address: ["10.5.0.2/32"], publicKey: "pub", endpoint: "203.0.113.10:51820", allowedIps: ["0.0.0.0/0"])
        p.ss = ss; p.vmess = vmess
        return p
    }
    private func encoded(_ s: Setup) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(s)) as? [String: Any])
    }
    private func setup(_ opts: [String: [String: String]]) -> Setup {
        Setup(routes: [route("m"), route("v", "ivpn")], defaultRoute: "m", apps: [:], opts: opts)
    }

    // MARK: A6 · the toggle

    func testMullvadOffersAnAdvancedDisguiseToggleThatIsOffByDefault() throws {
        let option = try XCTUnwrap(Providers.get("mullvad")?.option("disguise"))
        XCTAssertEqual(option.label, "Disguise")
        XCTAssertEqual(option.defaultValue, "off")
        XCTAssertTrue(option.advanced)
        XCTAssertTrue(option.affectsCountries)
        guard case .toggle = option.kind else { return XCTFail("not a toggle") }
        XCTAssertTrue(option.accepts("on") && option.accepts("off"))
        XCTAssertFalse(option.accepts("shadowsocks"), "the toggle writes on or off; Android's words are only read")
        XCTAssertTrue(option.help.contains("Shadowsocks"))
        XCTAssertEqual(Providers.get("mullvad")?.linkOptions.map(\.key), ["adult", "gambling", "social", "owned", "port", "disguise"])
    }

    func testTheMullvadToggleReadsAsOnForTheAndroidWordOnly() {
        XCTAssertEqual(setup([:]).opt("mullvad", "disguise"), "off")
        XCTAssertEqual(setup(["mullvad": ["disguise": "on"]]).opt("mullvad", "disguise"), "on")
        XCTAssertEqual(setup(["mullvad": ["disguise": "shadowsocks"]]).opt("mullvad", "disguise"), "on")
        XCTAssertEqual(setup(["mullvad": ["disguise": "v2ray"]]).opt("mullvad", "disguise"), "off")
    }

    func testKeepIvpnDisguiseControlIsAsItWas() throws {
        let option = Providers.get("ivpn")!.linkOptions.first { $0.key == "disguise" }
        XCTAssertEqual(option?.label, "Disguise")
        XCTAssertEqual(option?.defaultValue, "off")
        XCTAssertEqual(option?.advanced, true)
        XCTAssertEqual(option?.affectsCountries, false)
        XCTAssertEqual(option?.help, "Wraps the tunnel in V2Ray so it looks like ordinary web traffic, for networks that block VPNs. A little slower. A server without it stays off")
        XCTAssertEqual(Providers.get("ivpn")?.linkOptions.map(\.key), ["list", "hardcore", "port", "disguise"])
    }

    // MARK: A6 · the words for an installed route

    func testALiveShadowsocksRouteSaysSoAndABlockedOrPendingOneDoesNot() {
        var s = setup(["mullvad": ["disguise": "on"]])
        s.apps["app"] = "m"
        let live = Compiler.Input(setup: s, links: ["m": .wg(server, peer(ss: hop))], apps: [:], selfPattern: "unbraid", socks5: [:])
        XCTAssertEqual(RouteText.shadowsocks(live, blocked: [:]), ["m"])
        XCTAssertTrue(place(s.routes[0], [:], shadowsocks: ["m"]).hasSuffix(" · through Shadowsocks"))
        XCTAssertFalse(place(s.routes[0], [:], shadowsocks: []).contains("Shadowsocks"))
        XCTAssertFalse(place(s.routes[0], [:], shadowsocks: ["other"]).contains("Shadowsocks"))
        // Held back by the picker: no link, or the route is in the blocked list.
        XCTAssertEqual(RouteText.shadowsocks(live, blocked: ["m": "waiting"]), [])
        XCTAssertEqual(RouteText.shadowsocks(Compiler.Input(setup: s, links: [:], apps: [:], selfPattern: "unbraid", socks5: [:]), blocked: [:]), [])
        // A plain tunnel left running while the toggle was just turned on, or a hop under a toggle that is off.
        let plain = Compiler.Input(setup: s, links: ["m": .wg(server, peer())], apps: [:], selfPattern: "unbraid", socks5: [:])
        XCTAssertEqual(RouteText.shadowsocks(plain, blocked: [:]), [])
        let off = Compiler.Input(setup: setup([:]), links: ["m": .wg(server, peer(ss: hop))], apps: [:], selfPattern: "unbraid", socks5: [:])
        XCTAssertEqual(RouteText.shadowsocks(off, blocked: [:]), [])
        XCTAssertEqual(RouteText.shadowsocks(nil, blocked: [:]), [])
    }

    /// The label follows the routes the compiler builds a tunnel for: a route only the proxy's host app used is dropped
    /// (that app goes Direct while the proxy runs), so it must not claim a hop.
    func testARouteTheCompilerDroppedForTheProxyHostAppHasNoLabel() {
        let owner = "org.mozilla.firefox"
        let proxy = Socks5Profile(name: "Office proxy", host: "127.0.0.1", port: 1080, item: "4E81C740-5D00-499E-B09D-1782DBA6BE80", proxyApp: owner)
        var s = Setup(routes: [route("m"), Route(id: "office", socks5: proxy)], defaultRoute: DIRECT, apps: [owner: "m", "office-client": "office"],
                      opts: ["mullvad": ["disguise": "on"]])
        let links: [String: Link] = ["m": .wg(server, peer(ss: hop))]
        let input = Compiler.Input(setup: s, links: links, apps: [owner: ["firefox"]], selfPattern: "unbraid", socks5: [:])
        XCTAssertEqual(RouteText.shadowsocks(input, blocked: [:]), [], "the proxy runs, its host app goes Direct, nothing uses the route")
        s.apps["office-client"] = nil
        let free = Compiler.Input(setup: s, links: links, apps: [owner: ["firefox"]], selfPattern: "unbraid", socks5: [:])
        XCTAssertEqual(RouteText.shadowsocks(free, blocked: [:]), ["m"])
        // An unused route is never described either.
        s.apps = [:]
        XCTAssertEqual(RouteText.shadowsocks(Compiler.Input(setup: s, links: links, apps: [:], selfPattern: "unbraid", socks5: [:]), blocked: [:]), [])
    }

    func testKeepAnIvpnRouteNeverSaysShadowsocksAndPlacesReadAsBefore() {
        let s = setup(["ivpn": ["disguise": "on"], "mullvad": ["disguise": "on"]])
        let vmess = Vmess(server: "149.22.83.99", port: 80, uuid: "27de860d-5601-412d-8b71-baa048a94b98")
        let input = Compiler.Input(setup: s, links: ["v": .wg(server, peer(vmess: vmess))], apps: [:], selfPattern: "unbraid", socks5: [:])
        XCTAssertEqual(RouteText.shadowsocks(input, blocked: [:]), [])
        let r = s.routes[0]
        XCTAssertEqual(place(r, [:]), place(r, [:], tcp: [], routes: [], name: nil, shadowsocks: []))
        XCTAssertFalse(place(r, [:]).contains("Shadowsocks"))
    }

    // MARK: A7 · format 8 only for Shadowsocks

    func testShadowsocksModeIsWrittenAsFormat8EvenWithoutAMullvadRoute() throws {
        for value in ["on", "shadowsocks"] {
            let s = setup(["mullvad": ["disguise": value]])
            XCTAssertEqual(s.format, 8, value)
            XCTAssertEqual(try encoded(s)["version"] as? Int, 8, value)
            XCTAssertEqual(Setup(routes: [], defaultRoute: DIRECT, apps: [:], opts: ["mullvad": ["disguise": value]]).format, 8, "no Mullvad route yet")
            // Round trip: both words come back as "on", at format 8.
            let back = try JSONDecoder().decode(Setup.self, from: JSONEncoder().encode(s))
            XCTAssertEqual(back.opts["mullvad"]?["disguise"], "on")
            XCTAssertEqual(back.format, 8)
            XCTAssertEqual((try encoded(s)["opts"] as? [String: [String: String]])?["mullvad"]?["disguise"], "on")
        }
    }

    func testKeepEverythingElseKeepsItsOldFormat() throws {
        // IVPN's disguise, in either spelling it reads, and imported ss:// servers.
        XCTAssertEqual(setup(["ivpn": ["disguise": "on"]]).format, 1)
        XCTAssertEqual(setup(["ivpn": ["disguise": "v2ray"]]).format, 1)
        // Off, absent, and an alias that belongs to the other provider.
        XCTAssertEqual(setup(["mullvad": ["disguise": "off"]]).format, 1)
        XCTAssertEqual(setup([:]).format, 1)
        XCTAssertEqual(setup(["mullvad": ["disguise": "v2ray"]]).format, 1)
        XCTAssertEqual(setup(["ivpn": ["disguise": "shadowsocks"]]).format, 1)
        XCTAssertEqual(setup(["mullvad": ["disguise": "nonsense"]]).format, 1)
        var s = setup([:])
        s.routes.append(Route(id: "i", ss: SsProfile(name: "x", server: "198.51.100.1", port: 8388, method: "aes-256-gcm", password: "pw")))
        XCTAssertEqual(s.format, 1)
        // The existing higher numbers stay: a Via is 4 whatever the disguise says about IVPN.
        var via = setup(["ivpn": ["disguise": "on"]])
        via.routes[0].via = "v"
        XCTAssertEqual(via.format, 4)
        // And Shadowsocks takes precedence over them.
        via.opts["mullvad"] = ["disguise": "on"]
        XCTAssertEqual(via.format, 8)
    }

    func testAnOlderReaderRefusesAShadowsocksSetupAndBackupButNotTheOthers() throws {
        let on = setup(["mullvad": ["disguise": "on"]])
        let ivpn = setup(["ivpn": ["disguise": "on"]])
        // The setup file: what 1.4.2 compares with its own format (7).
        XCTAssertGreaterThan(try XCTUnwrap(encoded(on)["version"] as? Int), v142)
        XCTAssertLessThanOrEqual(ivpn.format, v142)
        XCTAssertGreaterThan(Setup.format, v142, "this build reads what it writes")
        XCTAssertNoThrow(try JSONDecoder().decode(Setup.self, from: JSONEncoder().encode(on)))
        // The backup carries the same number in its setup, which 1.4.2 refuses as newer, whole.
        func version(_ s: Setup) throws -> Int? {
            let top = try XCTUnwrap(JSONSerialization.jsonObject(with: Backup.export(s, app: "1.5.0", created: .now, keys: false)) as? [String: Any])
            return (top["mac"] as? [String: Any])?["version"] as? Int
        }
        XCTAssertEqual(try version(on), 8)
        XCTAssertNil(try version(ivpn), "an IVPN backup reads exactly as before")
        XCTAssertNoThrow(try Backup.read(Backup.export(on, app: "1.5.0", created: .now, keys: false)))
        XCTAssertNoThrow(try Backup.read(Backup.export(ivpn, app: "1.5.0", created: .now, keys: false)))
        // The refusal of a number above the reader's own is never a write or a quarantine: StoreTests
        // testASetupFromANewerBuildIsNeverSavedOverUntilStartFresh and BackupTests' newer cases hold it for any number.
        var above = try XCTUnwrap(JSONSerialization.jsonObject(with: Backup.export(on, app: "1.5.0", created: .now, keys: false)) as? [String: Any])
        var mac = try XCTUnwrap(above["mac"] as? [String: Any])
        mac["version"] = Setup.format + 1
        above["mac"] = mac
        XCTAssertThrowsError(try Backup.read(JSONSerialization.data(withJSONObject: above))) { XCTAssertEqual($0 as? Backup.Failure, .newer) }
    }
}
