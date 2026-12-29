import XCTest

/// Provider-owned key provenance, including hostile catalogue substitutions.
final class KeySourcesTests: XCTestCase {
    private typealias F = ProviderFixtures

    func testSurfsharkTakesOnlyAddressesFromCatalogue() async throws {
        let live = try Surfshark.parse(Fixture.data("surfshark_clusters.json"))
        var p = F.surfshark()
        p.catalogue = { [Catalog.Entry(vpn: "wireguard", country: live[0].country, hostname: live[0].hostname, wgpubkey: F.evil, ips: ["198.51.100.66"])] }
        let a = try await F.signed(p)
        let l = try F.wg(await p.link(Location(provider: p.id, country: live[0].place), a) { live })
        XCTAssertEqual(l.peer.endpoint, "198.51.100.66:51820")
        XCTAssertEqual(l.peer.publicKey, live[0].wgpubkey)
    }

    func testSurfsharkIgnoresCatalogueHostsItDoesNotList() async throws {
        let live = try Surfshark.parse(Fixture.data("surfshark_clusters.json"))
        var p = F.surfshark()
        p.catalogue = { [Catalog.Entry(vpn: "wireguard", country: live[0].country, hostname: "nl-evil.prod.surfshark.com", wgpubkey: F.evil, ips: ["198.51.100.66"])] }
        let a = try await F.signed(p)
        await F.rejects("No Surfshark server for \(live[0].place)") {
            _ = try await p.link(Location(provider: p.id, country: live[0].place), a) { live }
        }
    }

    func testSurfsharkKeepsItsLastListWhenApiIsDown() async throws {
        let body = Fixture.data("surfshark_clusters.json")
        var p = F.surfshark()
        p.live = { body }
        p.catalogue = { try F.addresses(body) }
        let account = try await p.signIn(["key": F.priv])
        let fresh = try await p.countries(account)
        XCTAssertFalse(fresh.isEmpty)
        XCTAssertEqual(p.snapshot.read(), body)
        p.live = { throw Fail("down") }
        let cached = try await p.countries(account)
        XCTAssertEqual(cached, fresh)
    }

    func testSurfsharkListsOnlyPlacesWithServerAddresses() async throws {
        let body = F.data(#"[{"country":"Germany","location":"East","connectionName":"one.example","pubKey":"\#(F.key)"},{"country":"Germany","location":"West","connectionName":"two.example","pubKey":"\#(F.key)"},{"country":"Cyprus","location":"South","connectionName":"three.example","pubKey":"\#(F.key)"}]"#)
        var p = F.surfshark()
        p.live = { body }
        p.catalogue = { try Array(F.addresses(body).prefix(1)) }
        let countries = try await p.countries(p.signIn(["key": F.priv]))
        XCTAssertEqual(countries.map(\.name), ["Germany"])
        XCTAssertEqual(countries.first?.cities.map(\.name), ["East"])
        XCTAssertFalse(Surfshark.offers(Location(provider: p.id, country: "Cyprus"), countries))
        XCTAssertFalse(Surfshark.offers(Location(provider: p.id, country: "Germany", region: "West"), countries))
        XCTAssertTrue(Surfshark.offers(Location(provider: p.id, country: "Germany", region: "East"), countries))
    }

    func testSurfsharkWithoutOwnListFails() async throws {
        var p = F.surfshark()
        p.catalogue = { XCTFail("Catalogue must not supply keys"); return [] }
        let account = try await p.signIn(["key": F.priv])
        await F.rejects("Surfshark's server list can't be reached right now") { _ = try await p.countries(account) }
    }

    func testSurfsharkKeepsOldCopyWhenApiHasNothingUsable() async throws {
        let body = Fixture.data("surfshark_clusters.json")
        var p = F.surfshark()
        p.snapshot = .memory(body)
        p.catalogue = { try F.addresses(body) }
        p.live = { F.data("[]") }
        let countries = try await p.countries(p.signIn(["key": F.priv]))
        XCTAssertFalse(countries.isEmpty)
        XCTAssertEqual(p.snapshot.read(), body)
        // From the saved copy: shown, not cached as today's.
        let fresh = try await p.freshCountries(p.signIn(["key": F.priv]))
        XCTAssertFalse(fresh.live)
        p.live = { body }
        let live = try await p.freshCountries(p.signIn(["key": F.priv]))
        XCTAssertTrue(live.live)
    }

    func testSurfsharkKeepsOldCopyWhenLiveReplyHasExplicitNull() async throws {
        let body = Fixture.data("surfshark_clusters.json")
        var p = F.surfshark()
        p.snapshot = .memory(body)
        p.catalogue = { try F.addresses(body) }
        p.live = { F.data(#"[{"country":null}]"#) }
        let account = try await p.signIn(["key": F.priv])
        let countries = try await p.countries(account)
        XCTAssertFalse(countries.isEmpty)
        XCTAssertEqual(p.snapshot.read(), body)
    }

    func testAirvpnFallbackUsesAccountKeyNotCatalogues() async throws {
        let cat = try F.catalog("airvpn").map { var e = $0; e.wgpubkey = F.evil; return e }
        var p = F.air()
        p.catalogue = { cat }
        let blob = try await p.signIn(["key": F.airConf])
        let l = try F.wg(await p.connect(Location(provider: p.id, country: cat[0].place), blob))
        XCTAssertEqual(l.peer.publicKey, F.key)
        XCTAssertEqual(l.peer.presharedKey, F.psk)
        XCTAssertTrue(cat.flatMap(\.ips).contains(l.server.ip))
    }

    func testAirvpnOnlyTheLiveListConfirmsAPinWasRemoved() async throws {
        @Sendable func row(_ name: String) -> Catalog.Entry {
            Catalog.Entry(vpn: "wireguard", country: "Netherlands", serverName: name, hostname: "nl.vpn.airdns.org", wgpubkey: F.evil, ips: ["198.51.100.2"])
        }
        var p = F.air()
        p.catalogue = { [row("Older")] }
        let blob = try await p.signIn(["key": F.airConf])
        let pin = Server(name: "New", host: "nl.vpn.airdns.org", ip: "198.51.100.1", publicKey: F.key, load: 0)
        let saved = try await p.connect(Location(provider: p.id, pinned: pin), blob)
        XCTAssertEqual(saved.server.ip, pin.ip)
        var restored = pin; restored.ip = ""; restored.publicKey = ""
        do {
            _ = try await p.connect(Location(provider: p.id, pinned: restored), blob)
            XCTFail("connected to a pin the catalogue does not know")
        } catch { XCTAssertFalse(error is Catalog.Gone, "\(error)") }
        p.catalogue = { [row("New")] }
        let found = try await p.connect(Location(provider: p.id, pinned: restored), blob)
        XCTAssertEqual(found.server.ip, "198.51.100.2")
        p.status = { F.data(#"{"servers":[{"public_name":"Older","country_name":"Netherlands","country_code":"NL","location":"Amsterdam","ip_v4_in1":"198.51.100.2","health":"ok"}]}"#) }
        do {
            _ = try await p.connect(Location(provider: p.id, pinned: pin), blob)
            XCTFail("kept a pin the live list no longer has")
        } catch { XCTAssertTrue(error is Catalog.Gone, "\(error)") }
    }

    func testSurfsharkBlankKeyBlocksOnlyItsPinUntilTheKeyReturns() async throws {
        let key = F.key
        let body = #"""
        [{"country":"Netherlands","connectionName":"blank.example","pubKey":" ","load":0},
         {"country":"Netherlands","connectionName":"healthy.example","pubKey":"\#(key)","load":1}]
        """#
        var p = F.surfshark()
        p.live = { Data(body.utf8) }
        p.catalogue = {
            [Catalog.Entry(vpn: "wireguard", country: "Netherlands", hostname: "blank.example", ips: ["198.51.100.1"]),
             Catalog.Entry(vpn: "wireguard", country: "Netherlands", hostname: "healthy.example", ips: ["198.51.100.2"])]
        }
        let account = try await p.signIn(["key": F.priv])
        let pin = Server(name: "blank", host: "blank.example", ip: "198.51.100.1", publicKey: key, load: 0)
        let pinned = Location(provider: p.id, pinned: pin)
        do {
            _ = try await p.connect(pinned, account)
            XCTFail("Expected a retryable block for the blank key")
        } catch { XCTAssertTrue(error is Catalog.UnusableKey, "\(error)") }
        let servers = try await p.servers(Location(provider: p.id), account, limit: 2)
        XCTAssertEqual(servers.map(\.host), ["healthy.example"])
        p.live = { Data(body.replacingOccurrences(of: #""pubKey":" ""#, with: #""pubKey":"\#(key)""#).utf8) }
        let recovered = try await p.connect(pinned, account)
        XCTAssertEqual(recovered.server.host, pin.host)
    }

    func testSurfsharkBlankPinStaysBlockedDuringListOutage() async throws {
        let key = F.key
        let healthy = #"{"country":"Netherlands","connectionName":"healthy.example","pubKey":"\#(key)"}"#
        let blank = #"{"country":"Netherlands","connectionName":"blank.example","pubKey":" "}"#
        var p = F.surfshark()
        p.live = { Data("[\(blank),\(healthy)]".utf8) }
        p.catalogue = { [] }
        let account = try await p.signIn(["key": F.priv])
        let pin = Location(provider: p.id, pinned: Server(name: "blank", host: "blank.example", ip: "198.51.100.1", publicKey: key, load: 0))
        let repicked = Location(provider: p.id, pinned: Server(name: "healthy", host: "healthy.example", ip: "198.51.100.2", publicKey: key, load: 0))
        func assertBlocked(_ provider: Surfshark, file: StaticString = #filePath, line: UInt = #line) async {
            do {
                _ = try await provider.connect(pin, account)
                XCTFail("The old pin must stay blocked", file: file, line: line)
            } catch { XCTAssertTrue(error is Catalog.UnusableKey, "\(error)", file: file, line: line) }
        }
        await assertBlocked(p)
        p.live = { throw Fail("list outage") }
        await assertBlocked(p)
        let other = try await p.connect(repicked, account)
        XCTAssertEqual(other.server.host, "healthy.example")

        p.live = { Data("[\(healthy)]".utf8) }
        _ = try await p.countries(account)
        p.live = { throw Fail("list outage") }
        await assertBlocked(p)

        let usable = blank.replacingOccurrences(of: #""pubKey":" ""#, with: #""pubKey":"\#(key)""#)
        p.live = { Data("[\(usable),\(healthy)]".utf8) }
        let recovered = try await p.connect(pin, account)
        XCTAssertEqual(recovered.server.host, "blank.example")
    }

    func testSurfsharkRestoresBlankKeyBlockFromItsSnapshot() async throws {
        let key = F.key
        let body = #"[{"country":"Netherlands","connectionName":"blank.example","pubKey":" "},{"country":"Netherlands","connectionName":"healthy.example","pubKey":"\#(key)"}]"#
        let blankStore = Surfshark.Snapshot.memory()
        var p = F.surfshark()
        p.snapshot = Surfshark.Snapshot(load: { nil }, save: { _ in }, blankStore: blankStore)
        p.live = { Data(body.utf8) }
        let account = try await p.signIn(["key": F.priv])
        _ = try await p.countries(account)
        p.live = { Data(#"[{"country":"Netherlands","connectionName":"healthy.example","pubKey":"\#(key)"}]"#.utf8) }
        _ = try await p.countries(account)
        let cached = try XCTUnwrap(p.snapshot.read())
        p.snapshot = Surfshark.Snapshot(load: { cached }, save: { _ in }, blankStore: blankStore)
        p.live = { throw Fail("list outage") }
        let server = Server(name: "blank", host: "blank.example", ip: "198.51.100.1", publicKey: key, load: 0)
        do {
            _ = try await p.connect(Location(provider: p.id, pinned: server), account)
            XCTFail("The new provider instance must load the recorded block")
        } catch { XCTAssertTrue(error is Catalog.UnusableKey, "\(error)") }
    }

    func testSurfsharkDropsMalformedKeysBeforeKeepingList() throws {
        let body = Fixture.text("surfshark_clusters.json")
        let first = try XCTUnwrap(Surfshark.parse(F.data(body)).first)
        for key in ["not-a-key", String(repeating: "A", count: 42) + "B="] {
            let bad = body.replacingOccurrences(of: first.wgpubkey!, with: key)
            XCTAssertFalse(try Surfshark.parse(F.data(bad)).contains { $0.hostname == first.hostname })
        }
    }

    func testSavedSurfsharkTunnelsNeedTrustedKey() async throws {
        let body = Fixture.data("surfshark_clusters.json")
        let live = try Surfshark.parse(body)
        var p = F.surfshark()
        p.catalogue = { live.map { var e = $0; e.ips = ["203.0.113.7"]; return e } }
        let blob = try await p.signIn(["key": F.priv])
        let good = try await p.link(Location(provider: p.id, country: live[0].place), p.keyAccount(blob)) { live }
        XCTAssertFalse(p.trusts(good, blob))
        p.snapshot = .memory(body)
        XCTAssertTrue(p.trusts(good, blob))
        var l = try F.wg(good)
        l.server.publicKey = F.evil; l.peer.publicKey = F.evil
        XCTAssertFalse(p.trusts(.wg(l.server, l.peer), blob))
    }

    func testAirvpnSavedAndPinnedTunnelsUseAccountKey() async throws {
        let p = F.air()
        let blob = try await p.signIn(["key": F.airConf])
        let a = try p.keyAccount(blob)
        let entries = try AirVpn.parse(Fixture.data("airvpn_status.json"), serverKey: F.key)
        let good = try await p.link(Location(provider: p.id, country: entries[0].place), a) { entries }
        XCTAssertTrue(p.trusts(good, blob))
        var l = try F.wg(good)
        l.server.publicKey = F.evil; l.peer.publicKey = F.evil
        XCTAssertFalse(p.trusts(.wg(l.server, l.peer), blob))
        let pinned = try F.wg(await p.link(Location(provider: p.id, pinned: l.server), a) { entries })
        XCTAssertEqual(pinned.peer.publicKey, F.key)
    }

    func testSurfsharkTrustsDownloadedConfKey() async throws {
        let entries = try Surfshark.parse(Fixture.data("surfshark_clusters.json"))
        var p = F.surfshark()
        p.catalogue = { entries.map { var e = $0; e.ips = ["203.0.113.7"]; return e } }
        let conf = F.conf("10.14.0.2/16", endpoint: "\(entries[0].hostname):51820", publicKey: entries[0].wgpubkey!)
        let blob = try await p.signIn(["key": conf])
        let link = try await p.link(Location(provider: p.id, country: entries[0].place), p.keyAccount(blob)) { entries }
        XCTAssertTrue(p.trusts(link, blob))
    }

    func testSnapshotSurvivesFailedSaveInMemory() {
        let snapshot = Surfshark.Snapshot(load: { nil }, save: { _ in throw Fail("disk full") })
        snapshot.write(F.data("list"))
        XCTAssertEqual(snapshot.read(), F.data("list"))
    }
}
