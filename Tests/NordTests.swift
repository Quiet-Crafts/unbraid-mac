import XCTest

final class NordTests: XCTestCase {
    private let key1 = "vOgsnvam/Xc6w8zfQeGcynOr8RMxYzpki3b0EaOkEoI="
    private let key2 = "PyLCXAQT8KkM4T+dUsOQfn+Ub3pGxfGlxkIApuig+hk="

    private func ovpn(_ n: String) -> String { Fixture.text("ovpn/\(n)") }

    func testNordPinListChecksPlaceAndGroup() throws {
        let body = Data(#"""
        [{"id":1,"name":"Example","hostname":"one.example.org","station":"192.0.2.1",
          "groups":[{"identifier":"legacy_p2p"}],
          "locations":[{"country":{"id":1,"code":"NL","city":{"id":2,"name":"Example"}}}]}]
        """#.utf8)
        func place(_ country: Int, _ city: Int, _ group: String) throws -> NordApi.Place {
            try NordApi.parsePlace(body, Location(countryId: country, cityId: city), tech: "openvpn_udp", group: group)
        }
        let valid = try place(1, 2, "legacy_p2p")
        XCTAssertEqual(valid.servers.map(\.host), ["one.example.org"])
        XCTAssertTrue(try NordApi.withIds(body, [1], needKey: false, group: Nord.dedicatedIp).isEmpty)
        XCTAssertEqual(try NordApi.withIds(body, [1], needKey: false, group: "legacy_p2p"), valid.servers)
        for wrong in [try place(3, 2, "legacy_p2p"), try place(1, 3, "legacy_p2p"), try place(1, 2, "legacy_standard")] {
            XCTAssertTrue(wrong.servers.isEmpty)
            XCTAssertEqual(wrong.named, ["one.example.org"])
            XCTAssertThrowsError(try Nord.refreshed(wrong, XCTUnwrap(valid.servers.first))) { XCTAssertFalse($0 is Catalog.Gone) }
        }
    }

    func testNordPinListNeedsReadableHostnames() throws {
        for body in [#"[{"id":1}]"#, #"[{"id":1,"hostname":" "}]"#,
                     #"[{"id":1,"hostname":"one.example.org"},{"id":2}]"#] {
            let data = Data(body.utf8)
            XCTAssertThrowsError(try NordApi.parsePlace(data, Location(), tech: "wireguard_udp", group: "legacy_standard"))
            XCTAssertThrowsError(try NordApi.parseDedicated(data, [1, 2], needKey: false))
        }
        let empty = try NordApi.parsePlace(Data("[]".utf8), Location(), tech: "wireguard_udp", group: "legacy_standard")
        let pin = Server(name: "Example", host: "one.example.org", ip: "192.0.2.1", publicKey: key1, load: 0)
        XCTAssertThrowsError(try Nord.refreshed(empty, pin)) { XCTAssertTrue($0 is Catalog.Gone) }
    }

    func testNordPickerClearsTheSelectionOnAGroupChange() {
        let pin = Server(name: "Example", host: "one.example.org", ip: "192.0.2.1", publicKey: key1, load: 0)
        let l = Location(provider: "nord", group: "legacy_p2p", pinned: pin)
        XCTAssertEqual(Nord.pickerSelection(l, group: "legacy_p2p"), l)
        XCTAssertNil(Nord.pickerSelection(l, group: nil))
        XCTAssertNil(Nord.pickerSelection(l, group: Nord.dedicatedIp))
    }

    func testNordPickerLookupTracksOnlyTheDedicatedAccount() {
        let dedicated = Nord.groupKey(Nord.dedicatedIp, protocol: nil)
        let p2p = Nord.groupKey("legacy_p2p", protocol: nil)
        let first = Nord.PickerLookup(dedicated, retry: 0, account: "account-one")
        XCTAssertNotEqual(first, Nord.PickerLookup(dedicated, retry: 0, account: "account-two"))
        XCTAssertNotEqual(first, Nord.PickerLookup(dedicated, retry: 0, account: nil))
        XCTAssertEqual(Nord.PickerLookup(p2p, retry: 0, account: "account-one"), Nord.PickerLookup(p2p, retry: 0, account: "account-two"))
    }

    func testNordPickerOpensStandardAliasesWithFavourites() {
        let pin = Server(name: "Example", host: "one.example.org", ip: "192.0.2.1", publicKey: key1, load: 0)
        let saved = Location(provider: "nord", group: "legacy_standard", proto: "wireguard_udp", pinned: pin)
        let opening = Nord.pickerOpening(saved)
        XCTAssertNil(opening.group)
        XCTAssertNil(opening.proto)
        XCTAssertEqual(opening.pinned, pin)
        XCTAssertTrue(Nord.matchesNordGroup(saved, opening.group, nil))
    }

    func testNordPickerKeepsARestoredPinButDropsAnOpenVpnOnlyServer() async throws {
        let restored = Server(name: "Example", host: "one.example.org", ip: "", publicKey: "", load: -1)
        let fresh = Server(name: restored.name, host: restored.host, ip: "192.0.2.1", publicKey: key1, load: 0)
        let saved = Location(provider: "nord", pinned: restored)
        let selection = Nord.pickerToSave(saved)
        XCTAssertEqual(selection.pinned, restored)
        var provider = Nord()
        provider.recommend = { _, _, _ in
            XCTFail("a restored pin must look up its own server")
            return []
        }
        provider.inPlace = { _, pin, tech, _ in
            XCTAssertEqual(pin, restored)
            XCTAssertEqual(tech, "wireguard_udp")
            return NordApi.Place(servers: [fresh], named: [fresh.host])
        }
        let connected = try await provider.connect(selection, JSON.encode(Nord.Account(token: "t", key: key2)))
        XCTAssertEqual(connected.server, fresh)
        var fromOpenVpn = saved
        fromOpenVpn.pinned?.ip = fresh.ip
        XCTAssertNil(Nord.pickerToSave(fromOpenVpn).pinned)
        fromOpenVpn.proto = "openvpn_udp"
        XCTAssertEqual(Nord.pickerToSave(fromOpenVpn).pinned, fromOpenVpn.pinned)
    }

    func testRateLimitRemainsAnHttpStatus() async {
        do {
            _ = try await NordApi.get("/test", request: { _, _, _ in throw Http.Status(code: 429) })
            XCTFail("expected rate limit")
        } catch {
            XCTAssertEqual((error as? Http.Status)?.code, 429)
            XCTAssertEqual(signInFailure(error, "NordVPN"), "NordVPN is limiting sign-in attempts. Wait a few minutes, then try again.")
        }
    }

    func testNordDoubleVpnProfilesParseAndValidate() throws {
        for n in ["nord-double.udp.ovpn", "nord-double.tcp.ovpn"] {
            let p = try Manual.parseOvpn(ovpn(n), name: "UK-NL #19", username: "user", password: "pass")
            let ep = try Manual.ovpnEndpoint("r-nord", p)
            XCTAssertEqual(ep["type"]?.str, "openvpn-client")
            XCTAssertEqual(ep["ping_restart_disabled"]?.bool, true)
            XCTAssertNil(ep["ping_restart"])
            XCTAssertEqual(ep["ping_interval"]?.str, "15s")
        }
    }

    func testNordProfilesStillOfferTheCbcCipherNordServersNeed() throws {
        let p = try Manual.parseOvpn(Nord.withLegacyCiphers(ovpn("nord-double.udp.ovpn")), name: "dv", username: "user", password: "pass")
        let ep = try Manual.ovpnEndpoint("r", p)
        let ciphers = ep["data_ciphers"]?.strs?.map { $0.uppercased() } ?? []
        XCTAssertTrue(ciphers.contains("AES-256-CBC") && ciphers.contains("AES-256-GCM"), "\(ciphers)")
        XCTAssertEqual(ep["data_ciphers_fallback"]?.str?.uppercased(), "AES-256-CBC")
    }

    func testParsesNordRecommendations() throws {
        let s = try XCTUnwrap(NordApi.parseServers(Fixture.data("recommendations.json")).first)
        XCTAssertNotNil(s.host.wholeMatch(of: /nl\d+\.nordvpn\.com/))
        XCTAssertEqual(s.city, "Amsterdam")
        XCTAssertEqual(s.publicKey.count, 44)
        XCTAssertEqual(try NordApi.parseServers(Fixture.data("recommendations.json")).count, 1)
    }

    func testNordRecommendationsCheckTheGroupAndKeepTheReturnedPlace() async throws {
        let body = Data(#"""
        [{"name":"One","hostname":"one.example.org","station":"192.0.2.1","groups":[{"identifier":"legacy_standard"}]},
         {"name":"Two","hostname":"two.example.org","station":"192.0.2.2","groups":[{"identifier":"legacy_p2p"}],
          "locations":[{"country":{"id":1,"code":"NL","city":{"id":2,"name":"Example"}}}]},
         {"name":"Three","hostname":"three.example.org","station":"192.0.2.3"}]
        """#.utf8)
        let location = Location(countryId: 3, cityId: 4, group: "legacy_p2p")
        let matching = try await NordApi.recommend(location, tech: "openvpn_udp", request: { url, _, _ in
            let query = try XCTUnwrap(URLComponents(string: url)?.queryItems)
            XCTAssertTrue(query.contains(URLQueryItem(name: "filters[servers_groups][identifier]", value: "legacy_p2p")))
            return body
        })
        XCTAssertEqual(matching.map(\.host), ["two.example.org"])
        let unrestricted = try await NordApi.recommend(Location(), tech: "openvpn_udp", request: { _, _, _ in body })
        XCTAssertEqual(unrestricted.map(\.host), ["one.example.org", "two.example.org", "three.example.org"])
        do {
            _ = try await NordApi.recommend(Location(group: "legacy_double_vpn"), tech: "openvpn_udp", request: { _, _, _ in body })
            XCTFail("expected an unexpected reply when no row belongs to the group")
        } catch { XCTAssertTrue(error is Fail) }
    }

    func testServersWithoutAWireGuardKeyAreSkippedOnlyWhenOneIsNeeded() throws {
        let body = Data(#"[{"name":"a #1","hostname":"a1.nordvpn.com","station":"1.2.3.4","load":9,"technologies":[]}]"#.utf8)
        XCTAssertTrue(try NordApi.parseServers(body).isEmpty)
        let s = try XCTUnwrap(NordApi.parseServers(body, needKey: false).first)
        XCTAssertEqual(s.publicKey, ""); XCTAssertEqual(s.load, 9); XCTAssertEqual(s.city, "")
        // A key that isn't one (32 bytes in Base64) counts as none.
        let bad = Data(#"[{"name":"a #1","hostname":"a1.nordvpn.com","station":"1.2.3.4","technologies":[{"identifier":"wireguard_udp","metadata":[{"name":"public_key","value":"not-a-key"}]}]}]"#.utf8)
        XCTAssertTrue(try NordApi.parseServers(bad).isEmpty)
    }

    func testGroupCountriesAreReadFromTheFullServerList() throws {
        let body = #"[{"hostname":"a","locations":[{"country":{"code":"US"}}]},{"hostname":"b","locations":[{"country":{"code":"NL"}}]},{"hostname":"c","locations":[{"country":{"code":"US"}}]}]"#
        XCTAssertEqual(try NordApi.countryCodes(Data(body.utf8)), ["US", "NL"])
    }

    func testDedicatedServersComeFromTheAccountsOwnService() throws {
        let services = #"""
            [{"ID":1,"expires_at":"2099-01-01 00:00:00","service":{"id":1,"name":"VPN"},"details":{}},
            {"ID":2,"expires_at":"2099-01-01 00:00:00","service":{"id":11,"name":"Dedicated IP"},"details":{"servers":[{"id":947235},{"id":947238}]}},
            {"ID":3,"expires_at":"2020-01-01 00:00:00","service":{"id":11,"name":"Dedicated IP"},"details":{"servers":[{"id":111}]}},
            {"ID":4,"expires_at":"2099-01-01 00:00:00","service":{"id":33,"name":"Dedicated server"},"details":{"servers":[{"id":222}]}}]
            """#
        var c = DateComponents(calendar: Calendar(identifier: .gregorian), timeZone: TimeZone(identifier: "UTC"), year: 2026, month: 10, day: 18, hour: 12)
        c.calendar = Calendar(identifier: .gregorian)
        let ids = try NordApi.dedicatedIds(Data(services.utf8), now: c.date!)
        XCTAssertEqual(ids, [947235, 947238])
        XCTAssertTrue(try NordApi.dedicatedIds(Data("[]".utf8)).isEmpty)

        func sv(_ id: Int, _ host: String) -> String {
            """
            {"id":\(id),"name":"United States #\(id)","hostname":"\(host).nordvpn.com","station":"89.187.175.\(id % 250)","load":3,
            "locations":[{"country":{"code":"US","city":{"name":"Dallas"}}}],
            "technologies":[{"identifier":"wireguard_udp","metadata":[{"name":"public_key","value":"\(key1)"}]}]}
            """
        }
        let all = "[\(sv(947235, "us2943")),\(sv(947238, "us2944")),\(sv(5, "us1"))]"
        let mine = try NordApi.withIds(Data(all.utf8), ids, needKey: true)
        XCTAssertEqual(mine.map(\.host), ["us2943.nordvpn.com", "us2944.nordvpn.com"])
        XCTAssertEqual(mine.first?.city, "Dallas")
        XCTAssertEqual(mine.first?.publicKey, key1)
    }

    func testTechFollowsTheGroupAndProtocol() {
        XCTAssertEqual(Nord.tech(Location()), "wireguard_udp")
        XCTAssertEqual(Nord.tech(Location(proto: "openvpn_tcp")), "openvpn_tcp")
        XCTAssertEqual(Nord.tech(Location(group: "legacy_double_vpn")), "openvpn_udp")
        XCTAssertEqual(Nord.tech(Location(group: "legacy_onion_over_vpn", proto: "wireguard_udp")), "openvpn_udp")
        XCTAssertEqual(Nord.tech(Location(group: "legacy_double_vpn", proto: "openvpn_tcp")), "openvpn_tcp")
    }

    func testAccountSurvivesARoundTripAndOldBlobsWithoutServiceCredentials() throws {
        let a = Nord.Account(token: "t", key: "k", user: "u", pass: "p")
        XCTAssertEqual(try Nord.account(JSON.encode(a)).user, "u")
        let old = try Nord.account(#"{"token":"t","key":"k"}"#)
        XCTAssertEqual(old.user, ""); XCTAssertEqual(old.pass, "")
        XCTAssertThrowsError(try Nord.account("{}"))
    }

    func testPeerUsesNordsFixedTunnelAddress() {
        let p = Nord.peer(Server(name: "n", host: "h", ip: "1.2.3.4", publicKey: key1, load: 1), "priv")
        XCTAssertEqual(p.endpoint, "1.2.3.4:51820"); XCTAssertEqual(p.address, ["10.5.0.2/32"]); XCTAssertEqual(p.publicKey, key1)
    }

    func testSignInRejectsAMalformedToken() async {
        do { _ = try await Nord().signIn(["token": "short"]); XCTFail("expected rejection") } catch {
            XCTAssertEqual(error.localizedDescription, "That doesn't look like a NordVPN token")
        }
    }

    func testSignInChecksTheServiceKeyAndOpenVpnRemotes() async throws {
        let valid = key1
        let good = try await NordApi.credentials("t", request: { _, _, _ in Data(#"{"nordlynx_private_key":"\#(valid)","username":"u","password":"p"}"#.utf8) })
        XCTAssertEqual(good.key, key1)
        // 31 bytes of key: refused at sign-in, not found later as a problem with a route.
        let short = Data(repeating: 1, count: 31).base64EncodedString()
        for key in [short, "not base64", ""] {
            do {
                _ = try await NordApi.credentials("t", request: { _, _, _ in Data(#"{"nordlynx_private_key":"\#(key)","username":"u","password":"p"}"#.utf8) })
                XCTFail("accepted key \(key)")
            } catch { XCTAssertEqual(error.localizedDescription, "Unexpected reply from NordVPN") }
        }
        let sv = Server(name: "UK #1", host: "uk1.nordvpn.com", ip: "89.238.150.123", publicKey: "", load: 1)
        XCTAssertNoThrow(try Nord.profile(ovpn("nord-double.udp.ovpn"), sv, user: "u", pass: "p"))
        let original = ovpn("nord-double.udp.ovpn")
        for remote in ["192.168.1.1 1194", "127.0.0.1 1194", "evil.example.com 1194", "10.0.0.1 1194"] {
            let tampered = original.replacingOccurrences(of: "remote 89.238.150.123 1231", with: "remote \(remote)")
            XCTAssertThrowsError(try Nord.profile(tampered, sv, user: "u", pass: "p"), remote)
        }
        // The parser also reads a directive spelled with leading dashes; the check sees what the parser sees.
        for extra in ["--remote 127.0.0.1 1194", "\tremote 192.168.1.1 1194", "remote \"10.0.0.1\" 1194"] {
            XCTAssertThrowsError(try Nord.profile(original + "\n" + extra + "\n", sv, user: "u", pass: "p"), extra)
        }
        // A profile with no remote at all is refused here too, not left to the parser.
        let none = original.split(separator: "\n").filter { !$0.hasPrefix("remote ") }.joined(separator: "\n")
        XCTAssertThrowsError(try Nord.profile(none, sv, user: "u", pass: "p"))
    }

    func testNordPinnedFavouriteKeepsItsGroup() {
        let pin = Server(name: "Test", host: "test1.nordvpn.com", ip: "192.0.2.1", publicKey: "", load: 0)
        let p2p = Location(provider: "nord", countryId: 153, countryCode: "NL", country: "Netherlands", group: "legacy_p2p", pinned: pin)
        let onion = Location(provider: "nord", countryId: 153, countryCode: "NL", country: "Netherlands", group: "legacy_onion_over_vpn", pinned: pin)
        let standard = Location(provider: "nord", countryId: 153, countryCode: "NL", country: "Netherlands", pinned: pin)
        func saved(_ l: Location) -> Location { var f = l.favKey; f.pinned = l.pinned; return f }
        XCTAssertNotEqual(p2p.favKey, onion.favKey)
        XCTAssertNotEqual(saved(p2p).group, saved(onion).group)
        XCTAssertEqual(standard.favKey, saved(standard).favKey)
    }

    func testNordGroupPlacesFilterCitiesAndHosts() throws {
        let body = #"""
        [{"hostname":"a.example","locations":[{"country":{"code":"US","city":{"name":"East"}}}]},
         {"hostname":"b.example","locations":[{"country":{"code":"NL"}}]},
         {"hostname":"c.example","locations":[{"country":{"code":"US","city":{"name":"West"}}}]}]
        """#
        let places = try NordApi.parseGroup(Data(body.utf8))
        let us = Country(id: 1, name: "USA", code: "US", serverCount: 3,
                         cities: [City(id: 1, name: "East"), City(id: 2, name: "West"), City(id: 3, name: "North")])
        let nl = Country(id: 2, name: "Netherlands", code: "NL", serverCount: 1)
        let ca = Country(id: 3, name: "Canada", code: "CA", serverCount: 1)
        var filteredUS = us
        filteredUS.cities = [us.cities[0], us.cities[1]]
        XCTAssertEqual(places.countries([us, nl, ca]), [filteredUS, nl])
        XCTAssertEqual(places.cities["US"], ["East", "West"])
        XCTAssertEqual(places.hosts, ["a.example", "b.example", "c.example"])
        var loc = Location(provider: "nord", countryCode: "US", city: "East", group: "legacy_p2p")
        XCTAssertTrue(Nord.matchesNordGroup(loc, "legacy_p2p", places))
        loc.city = "North"
        XCTAssertFalse(Nord.matchesNordGroup(loc, "legacy_p2p", places))
        loc.city = nil; loc.countryCode = "CA"
        XCTAssertFalse(Nord.matchesNordGroup(loc, "legacy_p2p", places))
        let pin = Server(name: "Old", host: "a.example", ip: "192.0.2.1", publicKey: "", load: 0)
        let p2pPin = Location(provider: "nord", group: "legacy_p2p", pinned: pin)
        XCTAssertTrue(Nord.matchesNordGroup(p2pPin, "legacy_p2p", places))
        XCTAssertFalse(Nord.matchesNordGroup(p2pPin, "legacy_onion_over_vpn", places))
        XCTAssertFalse(Nord.matchesNordGroup(p2pPin, nil, nil))
        var oldPin = p2pPin; oldPin.group = nil
        XCTAssertTrue(Nord.matchesNordGroup(oldPin, "legacy_p2p", places))
        var otherPin = p2pPin; otherPin.pinned?.host = "d.example"
        XCTAssertFalse(Nord.matchesNordGroup(otherPin, "legacy_p2p", places))
    }

    func testNordP2pSavedStarsFallBackWhenTheGroupListIsDown() {
        let pin1 = Server(name: "one", host: "one.nordvpn.com", ip: "192.0.2.1", publicKey: key1, load: 0)
        let pin2 = Server(name: "two", host: "two.nordvpn.com", ip: "192.0.2.2", publicKey: key1, load: 0)
        let pin3 = Server(name: "three", host: "three.nordvpn.com", ip: "192.0.2.3", publicKey: "", load: 0)
        let star1 = Location(provider: "nord", group: "legacy_p2p", pinned: pin1)
        let oldRoute = Location(provider: "nord", group: "legacy_p2p", pinned: pin2)
        let oldStar = Location(provider: "nord", pinned: pin2)
        let tcpStar = Location(provider: "nord", group: "legacy_p2p", pinned: pin3)
        let standard = Location(provider: "nord", group: "legacy_standard", pinned: pin1)
        let noAddress = Location(provider: "nord", group: "legacy_p2p", pinned: Server(name: "four", host: "four.nordvpn.com", ip: "", publicKey: key1, load: 0))
        let s = Setup(routes: [Route(id: "r", loc: oldRoute)], defaultRoute: "r",
                      favorites: [star1, oldStar, tcpStar, standard, noAddress])
        XCTAssertEqual(Nord.savedP2pPins(s, protocol: nil).map(\.favKey), [star1.favKey, oldStar.favKey])
        XCTAssertEqual(Nord.savedP2pPins(s, protocol: "openvpn_tcp").map(\.favKey), [star1.favKey, oldStar.favKey, tcpStar.favKey])
        var noRoutes = s; noRoutes.routes = []
        XCTAssertEqual(Nord.savedP2pPins(noRoutes, protocol: nil).map(\.favKey), [star1.favKey])
    }

    func testNordPinnedFavouritesUseTheGroupFilter() {
        let pin = Server(name: "Test", host: "test1.nordvpn.com", ip: "192.0.2.1", publicKey: "", load: 0)
        let places = NordApi.GroupPlaces(cities: [:], hosts: [pin.host])
        let standard = Location(provider: "nord", countryId: 153, countryCode: "NL", proto: "openvpn_udp", pinned: pin)
        func saved(_ l: Location) -> Location { var f = l.favKey; f.pinned = l.pinned; return f }
        let savedStandard = saved(standard)
        XCTAssertTrue(Nord.matchesNordGroup(savedStandard, nil, nil))
        XCTAssertEqual(standard.favKey.group, "legacy_standard")
        let onion = Location(provider: "nord", countryId: 153, countryCode: "NL", group: "legacy_onion_over_vpn", proto: "openvpn_udp", pinned: pin)
        let doubl = Location(provider: "nord", countryId: 153, countryCode: "NL", group: "legacy_double_vpn", proto: "openvpn_udp", pinned: pin)
        let p2p = Location(provider: "nord", countryId: 153, countryCode: "NL", group: "legacy_p2p", pinned: pin)
        for group in Nord.openVpnOnly {
            let fav = saved(group == "legacy_onion_over_vpn" ? onion : doubl)
            XCTAssertFalse(Nord.matchesNordGroup(savedStandard, group, places))
            XCTAssertFalse(Nord.matchesNordGroup(fav, nil, nil))
            XCTAssertTrue(Nord.matchesNordGroup(fav, group, places))
            XCTAssertNotEqual(savedStandard.favKey, fav.favKey)
            XCTAssertNotEqual(LinkPicker.pinKey(standard), LinkPicker.pinKey(onion))
            XCTAssertTrue(LinkPicker.cacheKey(Route(id: "pin", loc: onion), account: "acc").hasSuffix("|group"))
        }
        XCTAssertFalse(Nord.matchesNordGroup(saved(p2p), "legacy_onion_over_vpn", places))
        XCTAssertFalse(Nord.matchesNordGroup(saved(p2p), "legacy_double_vpn", places))
        XCTAssertTrue(Nord.matchesNordGroup(saved(p2p), "legacy_p2p", places))
        XCTAssertFalse(Nord.matchesNordGroup(saved(p2p), nil, nil))
    }

    func testOnlyOnionAndDoubleGroupPinsNeedAGroupCheck() {
        let pin = Server(name: "Test", host: "test1.nordvpn.com", ip: "192.0.2.1", publicKey: key1, load: 0)
        XCTAssertFalse(Nord.needsGroupCheck(Location(provider: "nord", pinned: pin)))
        XCTAssertFalse(Nord.needsGroupCheck(Location(provider: "nord", group: "legacy_standard", pinned: pin)))
        XCTAssertFalse(Nord.needsGroupCheck(Location(provider: "nord", group: "legacy_p2p", pinned: pin)))
        XCTAssertTrue(Nord.needsGroupCheck(Location(provider: "nord", group: "legacy_onion_over_vpn", pinned: pin)))
        XCTAssertTrue(Nord.needsGroupCheck(Location(provider: "nord", group: "legacy_double_vpn", pinned: pin)))
        XCTAssertTrue(Nord.needsGroupCheck(Location(provider: "nord", group: Nord.dedicatedIp, pinned: pin)))
        XCTAssertFalse(Nord.needsGroupCheck(Location(provider: "nord", group: "legacy_onion_over_vpn")))
        XCTAssertFalse(Nord.needsGroupCheck(Location(provider: "mullvad", group: "legacy_onion_over_vpn", pinned: pin)))
    }

    func testNordGroupPinnedConnectUsesTheGroupAndFallsBackOnlyForP2p() async throws {
        let pin = Server(name: "Test", host: "test1.nordvpn.com", ip: "192.0.2.1", publicKey: key1, load: 0)
        let fresh = Server(name: "Test", host: "test1.nordvpn.com", ip: "192.0.2.9", publicKey: key2, load: 5)
        let blob = JSON.encode(Nord.Account(token: "t", key: key1))
        var p = Nord()
        p.inPlace = { loc, server, tech, group in
            XCTAssertEqual(server, pin)
            XCTAssertEqual(tech, "wireguard_udp")
            return NordApi.Place(servers: [fresh], named: [fresh.host])
        }
        let standard = Location(provider: "nord", countryId: 153, pinned: pin)
        let standardLink = try await p.connect(standard, blob)
        XCTAssertEqual(standardLink.server, fresh)
        p.inPlace = { _, _, _, g in
            XCTAssertEqual(g, "legacy_p2p")
            throw URLError(.notConnectedToInternet)
        }
        let p2p = Location(provider: "nord", countryId: 153, group: "legacy_p2p", pinned: pin)
        let p2pLink = try await p.connect(p2p, blob)
        XCTAssertEqual(p2pLink.server, pin)
        p.inPlace = { _, _, _, _ in throw URLError(.notConnectedToInternet) }
        let onion = Location(provider: "nord", countryId: 153, group: "legacy_onion_over_vpn", proto: "openvpn_udp", pinned: pin)
        do { _ = try await p.connect(onion, blob); XCTFail("expected group check failure") } catch {
            XCTAssertTrue(error is Fail); XCTAssertTrue(error.localizedDescription.contains("server group"))
        }
        p.inPlace = { _, _, _, _ in NordApi.Place(servers: [], named: []) }
        do { _ = try await p.connect(p2p, blob); XCTFail("expected gone") } catch let e as Catalog.Gone {
            XCTAssertTrue(e.errorDescription?.contains("server group") == true)
        }
        p.inPlace = { _, _, _, _ in NordApi.Place(servers: [], named: [pin.host]) }
        do { _ = try await p.connect(p2p, blob); XCTFail("expected unusable") } catch {
            XCTAssertTrue(error is Fail); XCTAssertTrue(error.localizedDescription.contains("can't use"))
        }
        let dedicatedLoc = Location(provider: "nord", countryId: 228, countryCode: "US", city: "East", group: Nord.dedicatedIp, pinned: pin)
        p.dedicatedApi = { _, _ in throw URLError(.notConnectedToInternet) }
        do { _ = try await p.connect(dedicatedLoc, blob); XCTFail("expected group check failure") } catch {
            XCTAssertTrue(error is Fail); XCTAssertTrue(error.localizedDescription.contains("server group"))
        }
    }

    func testDedicatedPinOmittedFromTheListIsOnlyGoneWhenItsAssignmentIsGone() async throws {
        let pin = Server(name: "One", host: "one.example.org", ip: "192.0.2.1", publicKey: key1, load: 0)
        let loc = Location(provider: "nord", group: Nord.dedicatedIp, pinned: pin)
        let blob = JSON.encode(Nord.Account(token: "t", key: key1))
        let other = Data(#"""
        [{"id":2,"name":"Two","hostname":"two.example.org","station":"192.0.2.2",
          "groups":[{"identifier":"legacy_dedicated_ip"}],
          "technologies":[{"identifier":"wireguard_udp","metadata":[{"name":"public_key","value":"\#(key2)"}]}]}]
        """#.utf8)
        for (ids, body, gone) in [(Set([1]), Data("[]".utf8), false), (Set([1, 2]), other, false),
                                  (Set([2]), other, true), (Set<Int>(), other, true)] {
            let listed = try NordApi.parseDedicated(body, ids, needKey: true)
            var provider = Nord()
            provider.dedicatedApi = { _, _ in listed }
            do {
                _ = try await provider.connect(loc, blob)
                XCTFail("expected the pin to be unavailable")
            } catch {
                XCTAssertEqual(error is Catalog.Gone, gone)
                if !gone { XCTAssertTrue(error.localizedDescription.contains("Try again later")) }
            }
        }
    }

    func testDedicatedLocationsUseTheAccountsServersAndCity() async throws {
        let east = Server(name: "US #1", host: "us1.nordvpn.com", ip: "192.0.2.10", publicKey: key1, load: 0, city: "East", country: "US")
        let west = Server(name: "US #2", host: "us2.nordvpn.com", ip: "192.0.2.11", publicKey: key1, load: 0, city: "West", country: "US")
        let toronto = Server(name: "CA #1", host: "ca1.nordvpn.com", ip: "192.0.2.12", publicKey: key1, load: 0, city: "Toronto", country: "CA")
        let blob = JSON.encode(Nord.Account(token: "t", key: key1))
        let places = try await Nord.dedicatedPlaces(blob, protocol: nil) { _, tech in
            XCTAssertEqual(tech, "wireguard_udp")
            return NordApi.Dedicated(servers: [east, west, toronto], named: [east.host, west.host, toronto.host])
        }
        XCTAssertEqual(places.cities, ["US": Set(["East", "West"]), "CA": Set(["Toronto"])])
        XCTAssertEqual(places.hosts, Set(["us1.nordvpn.com", "us2.nordvpn.com", "ca1.nordvpn.com"]))
        XCTAssertTrue(Nord.matchesDedicated(Location(countryCode: "US", city: "East"), east))
        XCTAssertTrue(Nord.matchesDedicated(Location(countryCode: "us", city: "east"), east))
        XCTAssertFalse(Nord.matchesDedicated(Location(countryCode: "US", city: "West"), east))
        XCTAssertFalse(Nord.matchesDedicated(Location(countryCode: "CA"), east))
        var p = Nord()
        p.dedicatedApi = { _, _ in NordApi.Dedicated(servers: [east], named: [east.host]) }
        var westLoc = Location(provider: "nord", countryId: 228, countryCode: "US", country: "United States", cityId: 3, city: "West", group: Nord.dedicatedIp)
        let westServers = try await p.servers(westLoc, blob, limit: 20)
        XCTAssertTrue(westServers.isEmpty)
        do { _ = try await p.connect(westLoc, blob); XCTFail("expected mismatch") } catch {
            XCTAssertTrue(error is Unsupported); XCTAssertTrue(error.localizedDescription.contains("West"))
            XCTAssertTrue(error.localizedDescription.contains("Choose another location"))
        }
        var eastLoc = westLoc; eastLoc.city = "East"; eastLoc.cityId = 2
        let eastServers = try await p.servers(eastLoc, blob, limit: 20)
        XCTAssertEqual(eastServers, [east])
        westLoc.pinned = east
        do { _ = try await p.connect(westLoc, blob); XCTFail("expected pinned mismatch") } catch {
            XCTAssertTrue(error is Unsupported); XCTAssertTrue(error.localizedDescription.contains("West"))
        }
        p.dedicatedApi = { _, _ in NordApi.Dedicated(servers: [], unusable: false, named: []) }
        do { _ = try await p.connect(eastLoc, blob); XCTFail("expected empty account") } catch {
            XCTAssertTrue(error is Unsupported); XCTAssertTrue(error.localizedDescription.contains("no Dedicated IP"))
        }
        p.dedicatedApi = { _, _ in NordApi.Dedicated(servers: [], unusable: true, named: []) }
        do { _ = try await p.servers(eastLoc, blob, limit: 20); XCTFail("expected unusable details") } catch {
            XCTAssertTrue(error is Fail); XCTAssertTrue(error.localizedDescription.contains("can't use"))
        }
    }
}
