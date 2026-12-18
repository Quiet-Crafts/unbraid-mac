import XCTest

/// Websites with a route of their own: how an address is kept, and how the saved setup and its profiles carry them.
final class SitesTests: XCTestCase {
    private var setup: Setup {
        Setup(routes: [Route(id: "nl", loc: Location(countryId: 153, countryCode: "NL", country: "Netherlands")),
                       Route(id: "us", loc: Location(countryId: 228, countryCode: "US", country: "United States")),
                       Route(id: "it", loc: Location(countryId: 106, countryCode: "IT", country: "Italy"))],
              defaultRoute: "nl", apps: ["com.a": "us"],
              sites: ["example.com": "it", "api.example.com": "us", "bank.example": DIRECT])
    }

    private func saved(_ s: Setup) throws -> Data {
        let e = JSONEncoder(); e.outputFormatting = [.sortedKeys]
        return try e.encode(s)
    }

    /// a name one of this Mac's local rules matches is said as a match, in the Apps table route
    /// cell's own words, and a Block still shows nothing.
    func testWebsiteRowTextSaysALocalDNSRuleMatchesWhenRulesAreSupplied() {
        var saved = setup
        saved.sites = ["nas.corp.lan": DIRECT, "blocked.corp.lan": BLOCK]
        saved.prefs.dnsRules = [
            DnsRule(names: "lan", server: "192.0.2.53", via: .tailscale),
            DnsRule(names: "corp.lan", server: "192.0.2.54", via: .wireGuard),
        ]
        let row = Sites.rowText("nas.corp.lan", name: "nas.corp.lan", route: "Direct", in: saved, rules: saved.prefs.dnsRules)
        let reason = "A local DNS rule matches this name"
        XCTAssertEqual(reason, LocalNamesWording.ruleMatches, "The cell and the row say the agreed words once.")
        XCTAssertEqual(row.reason, reason)
        XCTAssertEqual(row.aside, "Not applied")
        XCTAssertEqual(row.tooltip, "nas.corp.lan\n" + reason)
        XCTAssertEqual(row.accessibility, "nas.corp.lan, Direct, " + reason)

        let blocked = Sites.rowText("blocked.corp.lan", name: "blocked.corp.lan", route: "Blocked", in: saved, rules: saved.prefs.dnsRules)
        XCTAssertNil(blocked.aside)
        XCTAssertNil(blocked.reason)
        XCTAssertEqual(blocked.tooltip, "blocked.corp.lan")
        XCTAssertEqual(blocked.accessibility, "blocked.corp.lan, Blocked")
    }

    /// nothing has seen a lookup answered, so no part of the row says a rule or a server did,
    /// and the rule's ending is not named either.
    func testWebsiteRowTextNeverSaysARuleOrServerAnswered() {
        var saved = setup
        saved.sites["nas.corp.lan"] = DIRECT
        let rules = [DnsRule(names: "corp.lan", server: "192.0.2.54", via: .wireGuard)]
        let row = Sites.rowText("nas.corp.lan", name: "nas.corp.lan", route: "Direct", in: saved, rules: rules)
        let said = [row.reason ?? "", row.tooltip, row.accessibility]
            + [row.aside ?? ""]
        for text in said {
            XCTAssertFalse(text.lowercased().contains("answer"), "Nothing has seen a lookup answered. \(text)")
            XCTAssertFalse(text.lowercased().contains("applied to"), "No protection is claimed. \(text)")
        }
        // The rule's ending is not named past the website's own name: the reason after it is the agreed words alone.
        let reasonLine = row.tooltip.components(separatedBy: "\n").dropFirst().joined(separator: "\n")
        XCTAssertEqual(reasonLine, "A local DNS rule matches this name")
        XCTAssertEqual(row.accessibility.replacingOccurrences(of: "nas.corp.lan, Direct, ", with: ""),
                       "A local DNS rule matches this name")
    }

    /// Today's bytes: the table supplies no rules, so a name a saved rule would match keeps the website's own sentence
    /// and the rule is not mentioned at all.
    func testWebsiteRowTextWithoutSuppliedRulesNeverMentionsALocalRule() {
        var saved = setup
        saved.sites["nas.corp.lan"] = DIRECT
        saved.prefs.dnsRules = [DnsRule(names: "corp.lan", server: "192.0.2.54", via: .wireGuard)]
        let row = Sites.rowText("nas.corp.lan", name: "nas.corp.lan", route: "Direct", in: saved)
        let reason = "Not applied: nas.corp.lan is a device on your own network, which Reach devices on this network in Settings › Home access looks after"
        XCTAssertEqual(Array((row.reason ?? "").utf8), Array(reason.utf8))
        XCTAssertEqual(row.aside, "Not applied")
        XCTAssertEqual(Array(row.tooltip.utf8), Array(("nas.corp.lan\n" + reason).utf8))
        XCTAssertEqual(Array(row.accessibility.utf8), Array("nas.corp.lan, Direct, Not applied".utf8))
        XCTAssertFalse(row.tooltip.lowercased().contains("local dns rule"), "\(row.tooltip)")
    }

    /// The sentences this lane does not touch: a name no local rule matches keeps its own reason, whether rules are
    /// supplied or not, and a tailnet name keeps its own too.
    func testWebsiteRowTextKeepsTheSentenceForNamesALocalRuleDoesNotMatch() {
        var saved = setup
        saved.sites["printer.lan"] = "us"
        saved.sites["nas.internal"] = "us"
        let rules = [DnsRule(names: "corp.example", server: "192.0.2.53", via: .tailscale)]
        for supplied in [[], rules] {
            let device = Sites.rowText("printer.lan", name: "printer.lan", route: "United States", in: saved,
                                       rules: supplied)
            XCTAssertEqual(device.reason,
                           "Not applied: printer.lan is a device on your own network, which Reach devices on this network in Settings › Home access looks after")
            XCTAssertEqual(device.accessibility, "printer.lan, United States, Not applied")
            XCTAssertEqual(Sites.rowText("nas.internal", name: "nas.internal", route: "United States", in: saved,
                                         rules: supplied).reason,
                           "Not applied: nas.internal is a name for private networks, which unbraid leaves to them")
        }
        var tailnet = setup
        tailnet.home.tailscale = true
        tailnet.sites = ["nas.corp.ts.net": DIRECT]
        XCTAssertEqual(Sites.rowText("nas.corp.ts.net", name: "nas.corp.ts.net", route: "Direct", in: tailnet,
                                     rules: [DnsRule(names: "lan", server: "192.0.2.53", via: .tailscale)]).reason,
                       "Not applied: nas.corp.ts.net belongs to a Tailscale network, which Settings › Tailscale looks after")
    }

    func testWebsiteNotAppliedHasOnePrefix() {
        var saved = setup
        saved.sites["printer.localhost"] = DIRECT
        let row = Sites.rowText("printer.localhost", name: "printer.localhost", route: "Direct", in: saved)
        let reason = "Not applied: printer.localhost is this Mac itself, which apps reach without unbraid"
        XCTAssertEqual(row.reason, reason)
        XCTAssertEqual(row.tooltip, "printer.localhost\n" + reason)
        XCTAssertEqual(row.accessibility, "printer.localhost, Direct, Not applied")
    }

    func testAppsTableWebsiteRouteNotAppliedHasOnePrefix() {
        var saved = setup
        let name = "printer.localhost"
        saved.sites[name] = DIRECT
        let text = AppsTableRouteText(app: name, site: true, current: saved.sites[name],
                                      savedRoute: nil, label: "Direct", in: saved)
        XCTAssertEqual(text.tooltip, "Not applied: printer.localhost is this Mac itself, which apps reach without unbraid")
        XCTAssertEqual(text.accessibilityValue, "Direct, not applied")
    }

    /// a local DNS rule matching the name is said as a match, never as a server that answered.
    func testRouteTextSaysALocalDNSRuleMatchesWhenRulesAreSupplied() {
        var saved = setup
        saved.sites["nas.corp.lan"] = DIRECT
        let rules = [DnsRule(names: "lan", server: "192.0.2.53", via: .tailscale),
                     DnsRule(names: "corp.lan", server: "192.0.2.54", via: .wireGuard)]
        let text = AppsTableRouteText(app: "nas.corp.lan", site: true, current: saved.sites["nas.corp.lan"],
                                      savedRoute: nil, label: "Direct", rules: rules, in: saved)
        XCTAssertTrue(text.unapplied)
        XCTAssertEqual(text.reason, "A local DNS rule matches this name")
        XCTAssertEqual(text.tooltip, "A local DNS rule matches this name")
        XCTAssertEqual(text.accessibilityValue, "Direct, not applied")
        XCTAssertFalse(text.tooltip?.contains("Answered") ?? true, "Nothing has seen a lookup answered.")
        XCTAssertFalse(text.tooltip?.contains("corp.lan") ?? true, "The ending is not the route cell's business.")
    }

    /// The other half of the wording rule: a known local name is not applied to local names, whatever else is saved.
    func testRouteTextSaysNotAppliedToLocalNamesForKnownLocalNames() {
        var saved = setup
        saved.sites["printer.lan"] = "us"
        saved.sites["nas.internal"] = "us"
        let rules = [DnsRule(names: "corp.example", server: "192.0.2.53", via: .tailscale)]
        let local = AppsTableRouteText(app: "printer.lan", site: true, current: "us", savedRoute: nil,
                                       label: "United States", rules: rules, in: saved)
        XCTAssertEqual(local.reason, "Not applied to local names")
        XCTAssertEqual(local.tooltip, "Not applied to local names")
        XCTAssertEqual(local.accessibilityValue, "United States, not applied")
        // A private-network name is not one of the local network's own names: its own sentence stays, and no rule of
        // ours matches it.
        XCTAssertEqual(AppsTableRouteText(app: "nas.internal", site: true, current: "us", savedRoute: nil,
                                          label: "United States", rules: rules, in: saved).reason,
                       "Not applied: nas.internal is a name for private networks, which unbraid leaves to them")
    }

    /// Today's bytes, without rules supplied, and with rules supplied for a name that is not a local name.
    func testRouteTextWithoutRulesKeepsItsBytes() {
        var saved = setup
        saved.sites["printer.localhost"] = DIRECT
        var withRules = saved
        withRules.prefs.dnsRules = [DnsRule(names: "example.com", server: "192.0.2.53", via: .tailscale)]
        for fixture in [saved, withRules] {
            let plain = AppsTableRouteText(app: "printer.localhost", site: true, current: DIRECT, savedRoute: nil,
                                           label: "Direct", in: fixture)
            XCTAssertEqual(Array((plain.tooltip ?? "").utf8),
                           Array("Not applied: printer.localhost is this Mac itself, which apps reach without unbraid".utf8))
            XCTAssertEqual(Array(plain.accessibilityValue.utf8), Array("Direct, not applied".utf8))
        }
        var tailnet = saved
        tailnet.home.tailscale = true
        tailnet.sites = ["nas.corp.ts.net": DIRECT]
        let rules = [DnsRule(names: "lan", server: "192.0.2.53", via: .tailscale)]
        XCTAssertEqual(AppsTableRouteText(app: "nas.corp.ts.net", site: true, current: DIRECT, savedRoute: nil,
                                          label: "Direct", rules: rules, in: tailnet).reason,
                       "Not applied: nas.corp.ts.net belongs to a Tailscale network, which Settings › Tailscale looks after")
    }

    func testWebsiteTooltipsWithoutDNSRulesKeepTheirBytes() {
        var saved = setup
        saved.sites["printer.local"] = BLOCK
        var withRules = saved
        withRules.prefs.dnsRules = [DnsRule(names: "example.com", server: "192.0.2.53", via: .tailscale)]
        for fixture in [saved, withRules] {
            let ordinary = Sites.rowText("example.com", name: "example.com", route: "Italy", in: fixture)
            let blocked = Sites.rowText("printer.local", name: "printer.local", route: "Blocked", in: fixture)
            XCTAssertEqual(Array(ordinary.tooltip.utf8), Array("example.com".utf8))
            XCTAssertEqual(Array(ordinary.accessibility.utf8), Array("example.com, Italy".utf8))
            XCTAssertEqual(Array(blocked.tooltip.utf8),
                           Array("printer.local\nBlocked only where it passes unbraid: the devices on your network answer .local names themselves".utf8))
            XCTAssertEqual(blocked.accessibility, "printer.local, Blocked, Partly blocked")
        }
    }

    func testLocalDNSCoveringFindsTheLongestWholeEnding() {
        let broad = DnsRule(names: "example", server: "192.0.2.53", via: .tailscale)
        let narrow = DnsRule(names: "corp.example", server: "192.0.2.54", via: .wireGuard)
        for rules in [[broad, narrow], [narrow, broad]] {
            XCTAssertEqual(DnsRules.covering("NAS.CORP.EXAMPLE.", rules: rules), narrow)
            XCTAssertEqual(DnsRules.covering("corp.example", rules: rules), narrow)
            XCTAssertEqual(DnsRules.covering("notcorp.example", rules: rules), broad)
            XCTAssertNil(DnsRules.covering("corp.example.invalid", rules: rules))
            XCTAssertNil(DnsRules.covering("notexample", rules: rules))
        }
    }

    func testLocalDNSInactiveReasonNamesOnlyTheAnsweringRuleAndKeepsBlock() {
        let broad = DnsRule(names: "lan", server: "192.0.2.53", via: .tailscale)
        let narrow = DnsRule(names: "corp.lan", server: "192.0.2.54", via: .wireGuard)
        let rules = [broad, narrow]
        var saved = setup
        saved.sites = ["corp.lan": BLOCK, "nas.corp.lan": DIRECT, "other.lan": "us", "example.com": "us"]
        saved.prefs.dnsRules = rules

        XCTAssertEqual(Sites.inactiveReason("nas.corp.lan", in: saved, rules: rules), .dnsRule(ending: narrow.names))
        XCTAssertEqual(Sites.inactiveReason("other.lan", in: saved, rules: []), .ownNetwork(.device))
        XCTAssertNil(Sites.inactiveReason("corp.lan", in: saved, rules: rules))
        XCTAssertEqual(Sites.applied(saved)["corp.lan"], BLOCK)
        XCTAssertNil(Sites.inactiveReason("missing.corp.lan", in: saved, rules: rules))
        XCTAssertNil(Sites.inactiveReason("example.com", in: saved, rules: rules))
    }

    func testActiveTailscaleDomainTakesPrecedenceOverBroaderDNSRule() {
        let rule = DnsRule(names: "example.org", server: "192.0.2.53", via: .wireGuard)
        let peer = "peer.tail.example.org"
        var saved = setup
        saved.home.tailscale = true
        saved.home.tsControlUrl = "https://control.example"
        saved.home.tsSuffix = "tail.example.org"
        saved.home.tsSuffixConfirmed = true
        saved.sites[peer] = DIRECT

        XCTAssertEqual(Sites.inactiveReason(peer, in: saved, rules: [rule]), .ownNetwork(.tailscale))
    }

    func testLocalDNSInactiveReasonAlsoCoversOrdinaryWebsiteNames() {
        let rule = DnsRule(names: "example.org", server: "192.0.2.53", via: .wireGuard)
        let name = "www.example.org"
        var saved = setup
        saved.sites[name] = "us"

        XCTAssertEqual(Sites.inactiveReason(name, in: saved, rules: [rule]), .dnsRule(ending: rule.names))
    }

    func testLocalDNSCanonicalNamesMatchTaggedAndroid() {
        let valid = [
            ("lan", "lan"), ("LAN", "lan"), ("home.arpa.", "home.arpa"), ("  Fritz.Box  ", "fritz.box"),
            ("corp.example.net", "corp.example.net"), ("www.example.net", "www.example.net"),
            ("x。lan｡", "x.lan"), ("xn--x.lan", "xn--x.lan"), ("xn--bcher-kva.lan", "xn--bcher-kva.lan"),
            ("123.4", "123.4"), ("192.0.2.1", "192.0.2.1"), ("ab--cd.lan", "ab--cd.lan"),
        ]
        #if canImport(ICU)
        let international = [
            ("bücher.lan", "xn--bcher-kva.lan"), ("faß.lan", "fass.lan"), ("FAẞ.lan", "fass.lan"),
            ("σ.lan", "xn--4xa.lan"), ("ς.lan", "xn--4xa.lan"),
            ("é.lan", "xn--9ca.lan"), ("e\u{0301}.lan", "xn--9ca.lan"),
            ("x\u{200D}y.lan", "xy.lan"), ("x\u{200C}y.lan", "xy.lan"),
            ("\u{200B}lan", "lan"), ("lan\u{200B}", "lan"),
            ("K.lan", "k.lan"), ("İ.lan", "xn--i-9bb.lan"), ("a\u{00AD}b.lan", "ab.lan"),
            ("ＦＯＯ．lan", "foo.lan"), ("مثال.lan", "xn--mgbh0fb.lan"),
            ("א1א.lan", "xn--1-zhcb.lan"), ("é.ab--cd", "xn--9ca.ab--cd"),
            ("\u{0301}local.lan", "xn--local-5ed.lan"),
            ("\u{115F}local.lan", "xn--local-ofv.lan"), ("\u{1160}local.lan", "xn--local-ufv.lan"),
            ("\u{17B4}local.lan", "xn--local-kd3a.lan"), ("\u{17B5}local.lan", "xn--local-qd3a.lan"),
            ("\u{1806}local.lan", "local.lan"),
            ("\u{3164}local.lan", "xn--local-ufv.lan"), ("\u{FFA0}local.lan", "xn--local-ufv.lan"),
        ]
        #else
        let international: [(String, String)] = []
        XCTAssertNil(DnsRules.canonical("K.lan"), "Do not lowercase an unsupported Unicode spelling to ASCII")
        XCTAssertNil(DnsRules.canonical("bücher.lan"))
        XCTAssertNil(DnsRules.canonical("\u{200B}lan"), "Without ICU there is no Nameprep")
        #endif
        for (raw, expected) in valid + international {
            XCTAssertEqual(DnsRules.canonical(raw), expected, raw.debugDescription)
            XCTAssertEqual(DnsRules.canonical(expected), expected)
        }
        for stop in [".", "\u{3002}", "\u{FF0E}", "\u{FF61}"] {
            XCTAssertEqual(DnsRules.canonical(" Home.ARPA" + stop + " "), "home.arpa")
            #if canImport(ICU)
            XCTAssertEqual(DnsRules.canonical("bücher.lan" + stop), "xn--bcher-kva.lan")
            #endif
            XCTAssertNil(DnsRules.canonical("a" + stop + stop), "A second root stop is invalid")
        }
        let label63 = String(repeating: "a", count: 63)
        let atLimit = [label63, label63, label63, String(repeating: "z", count: 61)].joined(separator: ".")
        XCTAssertEqual(atLimit.utf8.count, 253)
        XCTAssertEqual(DnsRules.canonical(atLimit), atLimit)
        XCTAssertEqual(DnsRules.canonical(label63 + ".lan"), label63 + ".lan")
        for raw in ["", " ", ".", "a..lan", "-x.lan", "x-.lan", "xn--", "xn---", "xn--.lan", "xn--bcher-kva-.lan",
                    "la n", "lan/24", "x.lan@foo", "x:5", "[::1]", "https://x.lan", "x%2Elan", "*.lan", "x_.lan",
                    "🦄.lan", "\u{00AD}.lan", "x。lan..", label63 + "a.lan", atLimit + "z", "אa.lan", "aא.lan",
                    "א1.lan", "1א.lan", "مثال1.lan", "\u{0378}local.lan", "\u{A7CB}local.lan", "\u{A7DC}local.lan"] {
            XCTAssertNil(DnsRules.canonical(raw), raw.debugDescription)
        }
    }

    func testLocalDNSReservedNamesAndPublicWarningsMatchTaggedAndroid() {
        let refusals: [(String, DnsRules.Reserved)] = [
            ("", .root), (".", .root), ("localhost", .localhost), ("x.localhost", .localhost),
            ("ts.net", .tailnet), ("x.ts.net", .tailnet), ("arpa", .reverse), ("in-addr.arpa", .reverse),
            ("1.0.192.in-addr.arpa", .reverse), ("x.ip6.arpa", .reverse),
        ]
        for (name, expected) in refusals { XCTAssertEqual(DnsRules.refusal(name), expected, name) }
        for name in ["lan", "notlocalhost", "home.arpa", "nas.home.arpa", "fritz.box", "corp.example.net", "notts.net",
                     "x.arpa.example", "not.home.arpa.example"] {
            XCTAssertNil(DnsRules.refusal(name), name)
        }
        for name in ["com", "app", "me", "uk", "ai", "az"] {
            XCTAssertTrue(DnsRules.publicEnding(name), name)
            XCTAssertNil(DnsRules.refusal(name), "Public suffixes are warnings, not refusals")
        }
        for name in ["lan", "golf", "foo.com", "home.arpa", "a1", "xn--p1ai"] {
            XCTAssertFalse(DnsRules.publicEnding(name), name)
        }
    }

    func testLocalDNSServerPolicyMatchesTaggedAndroid() {
        // The address shape can be identical across the full first-octet range while eligibility changes.
        for first in 0...255 {
            let raw = "\(first).0.2.1"
            let reserved = first == 0 || first == 127 || (224...239).contains(first)
            XCTAssertEqual(DnsRules.server(raw), reserved ? nil : raw, raw)
        }
        XCTAssertEqual(DnsRules.server(" 192.0.2.22 "), "192.0.2.22")
        XCTAssertEqual(DnsRules.server("\u{00A0}192.0.2.22\u{00A0}"), "192.0.2.22")
        XCTAssertEqual(DnsRules.server("100.100.100.101"), "100.100.100.101")
        XCTAssertEqual(DnsRules.server("255.255.255.254"), "255.255.255.254")
        for raw in ["100.100.100.100", "255.255.255.255", "999.1.1.1", "192.0.2", "192.0.2.1/24", "192.0.2.1:53",
                    "2001:db8::1", "dns.example", "", "192.000.2.1", "192.0.2.+1", "192.0.2.١", "192.0.2.1.5",
                    "\u{200B}192.0.2.22", "192.0.2.22\u{200B}", "\u{200B}192.0.2.22\u{200B}"] {
            XCTAssertNil(DnsRules.server(raw), raw.debugDescription)
        }
    }

    func testLocalDNSStoredRulesMatchTaggedAndroidWithoutRepair() throws {
        let first = DnsRule(names: "lan", server: "192.0.2.1", via: .tailscale)
        let second = DnsRule(names: "nas.home.arpa", server: "192.0.2.2", via: .wireGuard)
        XCTAssertTrue(DnsRules.validStored([]))
        XCTAssertTrue(DnsRules.validStored([first, second]))
        XCTAssertTrue(DnsRules.validStored([second, first]))
        XCTAssertTrue(DnsRules.validStored([.init(names: "xn--x.lan", server: first.server, via: first.via)]))
        let rules = (1...33).map { DnsRule(names: "lan\($0)", server: "192.0.2.1", via: .tailscale) }
        XCTAssertTrue(DnsRules.validStored(Array(rules.prefix(32))))
        XCTAssertFalse(DnsRules.validStored(rules))
        XCTAssertFalse(DnsRules.validStored([first, first]))
        XCTAssertFalse(DnsRules.validStored([first, DnsRule(names: first.names, server: second.server, via: second.via)]))
        for names in ["LAN", "lan.", "localhost", "ts.net", "arpa", "bücher.lan", "a..lan"] {
            XCTAssertFalse(DnsRules.validStored([.init(names: names, server: first.server, via: first.via)]), names)
        }
        for address in [" " + first.server, "100.100.100.100", "127.0.0.1", "192.0.2.001"] {
            XCTAssertFalse(DnsRules.validStored([.init(names: first.names, server: address, via: first.via)]), address)
        }
        let good = try JSONEncoder().encode([first, second])
        XCTAssertEqual(try JSONDecoder().decode([DnsRule].self, from: good), [first, second])
        for via in ["ts", "wg", "xx"] {
            let json = Data(#"{"names":"lan","server":"192.0.2.1","via":"\#(via)"}"#.utf8)
            if via == "xx" { XCTAssertThrowsError(try JSONDecoder().decode(DnsRule.self, from: json)) }
            else { XCTAssertEqual(try JSONDecoder().decode(DnsRule.self, from: json).via.rawValue, via) }
        }
    }

    func testAnAddressIsKeptAsItsName() {
        for (raw, want) in [("netflix.com", "netflix.com"), (" https://www.Netflix.com/browse?x=1#top ", "netflix.com"),
                            ("http://user:pw@Example.org:8080/a", "example.org"), ("sub.example.co.uk.", "sub.example.co.uk"),
                            ("www.rai.it", "rai.it"), ("www.www.example.com", "example.com"), ("WWW.www.com", "www.com"),
                            ("münchen.de", "xn--mnchen-3ya.de"), ("www.com", "www.com")] {
            XCTAssertEqual(Sites.clean(raw), want, raw)
        }
        for bad in ["", "   ", "localhost", "com", "192.168.1.1", "http://10.0.0.1/x", "[2001:db8::1]", "exa mple.com", "-bad.com",
                    "bad-.com", "a_b.com", "*.example.com", "example..com", String(repeating: "a", count: 64) + ".com",
                    String(repeating: String(repeating: "a", count: 60) + ".", count: 5) + "com", "a.b\u{0}.com", "exam\"ple.com", "ex\\ample.com",
                    // What a browser reads as an IPv4 address: a last part that is a number, hexadecimal included.
                    "93.184.216.0x22", "0x7f.1", "example.0x1f", "example.0x", "1.2.3.04", "a.123"] {
            XCTAssertNil(Sites.clean(bad), bad)
        }
        // Read as a browser reads a web address: a backslash is a slash and tabs and line breaks are dropped, so what is
        // saved is the website a browser opens, never a name after an "@" in its path, query or fragment.
        for (raw, want) in [("https://example.com\\@evil.com", "example.com"), ("example.com\\@evil.com", "example.com"),
                            ("https://example.com\\x@evil.com/", "example.com"), ("https:\\\\example.com\\path", "example.com"),
                            ("https://example.com?@evil.com", "example.com"), ("https://example.com#@evil.com", "example.com"),
                            ("https://example.com/@evil.com", "example.com"), ("https://user:p@ss@example.com/", "example.com"),
                            ("exam\tple.com", "example.com"), ("https://exa\nmple.com/\r", "example.com"), ("example.com:443", "example.com")] {
            XCTAssertEqual(Sites.clean(raw), want, raw.debugDescription)
        }
        // A port as a browser takes it, or no website at all.
        for (raw, want) in [("example.com:99999", nil), ("example.com:1x", nil), ("http://example.com:abc/", nil),
                            ("https:/example.com:99999/path", nil), ("example.com:+80", nil), ("example.com:٨٠", nil),
                            ("http://example.com:065535/", "example.com"), ("Example.com:", "example.com"), ("example.com:0", "example.com")] as [(String, String?)] {
            XCTAssertEqual(Sites.clean(raw), want, raw)
        }
        // An international name shows its own letters beside its xn-- form, a long one xn-- first; others as they are.
        XCTAssertEqual(Sites.shown("xn--mnchen-3ya.de"), "münchen.de (xn--mnchen-3ya.de)")
        XCTAssertEqual(Sites.shown("xn--mnchen-3ya.de", asciiFirst: true), "xn--mnchen-3ya.de (münchen.de)")
        XCTAssertEqual(Sites.shown("example.com"), "example.com")
        // What is kept reads back as itself: a saved address is checked that way.
        for raw in ["WWW.netflix.com", "www.www.example.com", "www.com", "www.www.com", "https://www.a.b.example/x", "münchen.de"] {
            let kept = Sites.clean(raw)
            XCTAssertNotNil(kept, raw)
            XCTAssertEqual(kept.flatMap(Sites.clean), kept, raw)
            XCTAssertTrue(kept.map(Sites.isClean) ?? false, raw)
        }
        XCTAssertFalse(Sites.isClean("Example.com"))
        // A saved name is read by its syntax alone (the list of shared endings may be missing): a leading "www." is kept.
        XCTAssertTrue(Sites.isClean("www.example.com"))
        XCTAssertFalse(Sites.isClean("example.com/"))
    }

    func testTheMostSpecificWebsiteMatches() {
        let sites = ["example.com", "api.example.com", "bank.example"]
        XCTAssertEqual(SiteMatch.match("example.com", sites), "example.com")
        XCTAssertEqual(SiteMatch.match("WWW.Example.com.", sites), "example.com")
        XCTAssertEqual(SiteMatch.match("v2.api.example.com", sites), "api.example.com")
        XCTAssertNil(SiteMatch.match("notexample.com", sites))
        XCTAssertNil(SiteMatch.match("example.com.evil.org", sites))
        XCTAssertNil(SiteMatch.match("", sites))
    }

    func testANameUnderAnotherComesFirstAndRunsShareARoute() {
        let runs = Sites.runs(setup.sites)
        XCTAssertEqual(runs.map(\.id), ["us", DIRECT, "it"])
        XCTAssertEqual(runs.map(\.names), [["api.example.com"], ["bank.example"], ["example.com"]])
        let shared = Sites.runs(["b.com": "us", "a.com": "us"])
        XCTAssertEqual(shared.map(\.id), ["us"])
        XCTAssertEqual(shared.first?.names, ["a.com", "b.com"])
        // Deeper names first, whatever their routes are called.
        let deep = Sites.runs(["a.b.c.example": "zz", "example": "aa", "c.example": "mm"].filter { $0.key.contains(".") })
        XCTAssertEqual(deep.map(\.names), [["a.b.c.example"], ["c.example"]])
    }

    func testARouteOnlyAWebsiteUsesIsActive() {
        XCTAssertEqual(setup.activeRoutes.map(\.id), ["nl", "us", "it"])
        var none = setup
        none.sites = [:]
        XCTAssertEqual(none.activeRoutes.map(\.id), ["nl", "us"])
    }

    // MARK: The saved format

    func testASetupWithoutWebsitesIsWrittenAsBefore() throws {
        var s = setup
        s.sites = [:]
        s.profiles = [Profile(name: "Home", defaultRoute: "nl", apps: ["com.a": "us"])]
        let text = String(decoding: try saved(s), as: UTF8.self)
        XCTAssertFalse(text.contains("\"version\""))
        XCTAssertFalse(text.contains("\"sites\""))
        XCTAssertEqual(s.format, 1)
    }

    func testWebsitesStampTheFormatWhereverTheyAre() throws {
        XCTAssertEqual(setup.format, 2)
        XCTAssertTrue(String(decoding: try saved(setup), as: UTF8.self).contains("\"version\":2"))
        var inProfile = setup
        inProfile.sites = [:]
        inProfile.profiles = [Profile(name: "Trip", defaultRoute: "nl", sites: ["example.com": BLOCK])]
        XCTAssertEqual(inProfile.format, 2)
        var pending = setup
        pending.sites = [:]
        pending.profiles = [Profile(name: "Trip", defaultRoute: "nl")]
        pending.pendingSwitch = ProfileSwitch(id: UUID(), target: "Trip", from: nil, when: .now, switched: Profile(name: "Trip", defaultRoute: "nl"),
                                              before: Profile(name: "", defaultRoute: "nl", sites: ["example.com": "it"]))
        XCTAssertEqual(pending.format, 2)
        let back = try JSONDecoder().decode(Setup.self, from: saved(setup))
        XCTAssertEqual(back.sites, setup.sites)
        XCTAssertEqual(back, setup)
    }

    func testUnsupportedDNSRulesCannotDecodeAsLegacySetup() throws {
        let switched = #""id":"00000000-0000-4000-8000-000000000001","target":"Lab","when":0,"switched":{"name":"Lab","defaultRoute":"DIRECT"}"#
        let blocked = [
            #""prefs":{"dnsRules":[{"names":"lab","server":"192.0.2.1","via":"wg"}]}"#,
            #""prefs":{"dnsRules":null}"#, #""prefs":{"dnsRules":{}}"#, #""prefs":{"dnsRules":"bad","lan":null}"#,
            #""home":{"tsDns":{"routes":[{"names":"tail.example","servers":[]}]}}"#,
            #""home":{"tsDns":{"routes":null}}"#, #""home":{"tsDns":{"routes":{}}}"#,
            #""home":{"tsDns":{"routes":false}}"#, #""home":{"tsDns":"unknown"}"#,
            #""pendingSwitch":{\#(switched),"beforePrefs":{"dnsRules":[false]}}"#,
            #""pendingSwitch":{\#(switched),"switchedPrefs":{"dnsRules":null}}"#,
            #""pendingSwitch":{"when":"malformed","switchedPrefs":{"dnsRules":[{}]}}"#,
        ]
        let valid = [
            #""prefs":{}"#, #""prefs":{"dnsRules":[]}"#, #""home":{"tsDns":null}"#,
            #""home":{"tsDns":{}}"#, #""home":{"tsDns":{"routes":[]}}"#,
            #""pendingSwitch":{\#(switched),"beforePrefs":{"dnsRules":[]},"switchedPrefs":{"dnsRules":[]}}"#,
            #""pendingSwitch":{\#(switched),"beforePrefs":null,"switchedPrefs":null}"#,
        ]
        func setup(_ members: String, version: String?) -> Data {
            let outer = version.map { #""version":\#($0),"# } ?? ""
            return Data(("{" + outer + #""routes":[],"opts":{},"# + members + "}").utf8)
        }
        for strict in [false, true] {
            try SavedDecoding.$strict.withValue(strict) {
                for tag in [nil, "2", "8", "null", #""bad""#] {
                    for members in blocked {
                        XCTAssertThrowsError(try JSONDecoder().decode(Setup.self, from: setup(members, version: tag)),
                                             "\(members) with \(String(describing: tag)); strict = \(strict)")
                    }
                    for members in valid {
                        XCTAssertNoThrow(try JSONDecoder().decode(Setup.self, from: setup(members, version: tag)))
                    }
                }
                for version in [9, 10, 11] {
                    XCTAssertThrowsError(try JSONDecoder().decode(Setup.self, from: setup(blocked[0], version: String(version)))) {
                        XCTAssertEqual($0 as? Setup.Newer, .init(format: version))
                    }
                }
            }
        }
        XCTAssertNoThrow(try JSONDecoder().decode(Setup.self, from: setup(#""prefs":false"#, version: "2")),
                         "An unrelated bad legacy prefs container still uses the lenient recovery")
    }

    func testUnsupportedDNSRulesErrorPrecedesOrdinaryDecodeErrors() throws {
        let cases = [
            #"{"version":2,"routes":false,"prefs":{"dnsRules":null}}"#,
            #"{"version":"invalid","routes":false,"home":{"tsDns":{"routes":{}}}}"#,
            #"{"routes":false,"pendingSwitch":{"when":false,"switchedPrefs":{"dnsRules":[{}]}}}"#,
        ]
        for strict in [false, true] {
            try SavedDecoding.$strict.withValue(strict) {
                for json in cases {
                    XCTAssertThrowsError(try JSONDecoder().decode(Setup.self, from: Data(json.utf8))) {
                        XCTAssertTrue($0 is Setup.UnsupportedDNSRules, "The protected field must refuse before other malformed data")
                    }
                }
            }
        }
    }

    func testASetupFromANewerUnbraidIsRefusedWhole() throws {
        let newer = Data(#"{"version":9,"routes":[],"defaultRoute":"direct","sites":{"example.com":"block"}}"#.utf8)
        for strict in [false, true] {
            XCTAssertThrowsError(try SavedDecoding.$strict.withValue(strict) { try JSONDecoder().decode(Setup.self, from: newer) }) {
                XCTAssertEqual($0 as? Setup.Newer, Setup.Newer(format: 9))
            }
        }
        // This build's own number, and a file from before the number, are read.
        XCTAssertNoThrow(try JSONDecoder().decode(Setup.self, from: Data(#"{"version":2,"defaultRoute":"direct"}"#.utf8)))
        XCTAssertNoThrow(try JSONDecoder().decode(Setup.self, from: Data(#"{"defaultRoute":"direct"}"#.utf8)))
    }

    func testOnlyAddressesAsTheAppWritesThemAreRead() throws {
        let json = #"{"routes":[{"id":"nl"}],"defaultRoute":"nl","sites":{"example.com":"nl","Example.org":"nl","a b.com":"nl","x\".com":"nl","1.2.3.4":"nl"},"#
            + #""profiles":[{"name":"P","defaultRoute":"nl","sites":{"ok.example":"direct","bad..example":"nl"}}]}"#
        let s = try JSONDecoder().decode(Setup.self, from: Data(json.utf8))
        XCTAssertEqual(s.sites, ["example.com": "nl"])
        XCTAssertEqual(s.profiles.first?.sites, ["ok.example": DIRECT])
        // More than the app lets a profile hold is read (a pause's record may hold what ran and the blocks made since),
        // up to a bound; past it the blocks are what stays.
        let many = Dictionary(uniqueKeysWithValues: (0..<80).map { ("site\($0).example", "nl") })
        XCTAssertEqual(Setup.readable(many).count, 80)
        var huge = Dictionary(uniqueKeysWithValues: (0..<300).map { ("site\($0).example", "nl") })
        for i in 250..<300 { huge["site\(i).example"] = BLOCK }
        let kept = Setup.readable(huge)
        XCTAssertEqual(kept.count, Sites.readMax)
        XCTAssertEqual(kept.values.filter { $0 == BLOCK }.count, 50)
    }

    func testAWebsiteOnARouteThatIsGoneIsBlockedNotLeftToItsApp() throws {
        let json = #"{"routes":[{"id":"nl"}],"defaultRoute":"nl","sites":{"example.com":"gone","keep.example":"nl","d.example":"direct"},"#
            + #""profiles":[{"name":"P","defaultRoute":"nl","sites":{"p.example":"gone"}}]}"#
        let s = try JSONDecoder().decode(Setup.self, from: Data(json.utf8))
        XCTAssertEqual(s.sites, ["example.com": BLOCK, "keep.example": "nl", "d.example": DIRECT])
        XCTAssertEqual(s.profiles.first?.sites, ["p.example": BLOCK])
    }

    /// However a route goes (removed, its server removed, Tailscale signed out or set as the only feature, an import with
    /// no provider signed in), its websites follow their apps again at once, in the setup and its profiles, as removing
    /// the route by hand does; the rest stay, and a backup of what is left saves.
    func testWebsitesOnARouteThatGoesFollowTheirAppsWhereverItGoes() throws {
        let wg = WgPeer(name: "Own", privateKey: ProviderFixtures.priv, address: ["10.7.0.2/32"], publicKey: ProviderFixtures.key,
                        endpoint: "203.0.113.70:51820", allowedIps: ["0.0.0.0/0"])
        var imported = wg
        imported.endpoint = "203.0.113.71:51820"
        var before = Setup(routes: [Route(id: "nord", loc: Location(provider: "nord", countryCode: "NL", country: "Netherlands")),
                                    Route(id: "own", wg: wg, own: "s1"), Route(id: "ts", tsExit: "100.64.0.9", tsName: "exit")],
                           defaultRoute: "nord", apps: ["com.a": "own"],
                           sites: ["own.example": "own", "ts.example": "ts", "nord.example": "nord", "d.example": DIRECT, "b.example": BLOCK])
        before.servers = [OwnServer(id: "s1", wg: wg)]
        before.profiles = [Profile(name: "P", defaultRoute: "nord", apps: [:], sites: ["own.example": "own", "ts.example": "ts", "p.example": DIRECT])]
        for (name, remove, gone) in [
            ("removeRoute", { (s: inout Setup) in s.removeRoute("own") }, ["own"]),
            ("removeServer", { $0.removeServer("s1") }, ["own"]),
            ("dropTailscale", { $0.dropTailscale() }, ["ts"]),
            ("useTailscaleOnly", { $0.useTailscaleOnly(noProviders: true) }, ["nord"]),
            ("addImported", { _ = $0.addImported("", id: "new", signedIn: []) { $0.wg = imported } }, ["nord"]),
        ] as [(String, (inout Setup) -> Void, [String])] {
            let after = Store.edited(before, remove)
            let left = Set(after.routes.map(\.id) + [DIRECT, BLOCK])
            XCTAssertEqual(after.sites, before.sites.filter { !gone.contains($0.value) }, name)
            XCTAssertTrue(after.profiles.allSatisfy { $0.sites.values.allSatisfy(left.contains) }, name)
            XCTAssertEqual(after.profiles.first?.sites["p.example"], DIRECT, name)
            XCTAssertNoThrow(try Backup.read(Backup.export(after, app: "1.2.0", created: .now, keys: true)), name)
        }
    }

    /// Any change to the websites must reach the engine before a provider can delay it, as an app leaving Direct does.
    func testAWebsiteChangeNeedsTheInterimRules() {
        var moved = setup
        moved.sites["new.example"] = "us"
        XCTAssertTrue(LinkPicker.needsInterim(from: setup, to: moved))
        var blocked = setup
        blocked.sites["example.com"] = BLOCK
        XCTAssertTrue(LinkPicker.needsInterim(from: setup, to: blocked))
        XCTAssertFalse(LinkPicker.needsInterim(from: setup, to: setup))
        XCTAssertFalse(LinkPicker.needsInterim(from: nil, to: moved))
    }

    /// The setup a pause runs holds what is blocked, websites included: with none of either it needs no engine.
    func testAPauseKeepsBlockedWebsites() {
        XCTAssertTrue(Setup(routes: [], defaultRoute: DIRECT, apps: [:]).assignsNothing)
        XCTAssertFalse(Setup(routes: [], defaultRoute: DIRECT, apps: [:], sites: ["tracker.example": BLOCK]).assignsNothing)
        XCTAssertFalse(Setup(routes: [], defaultRoute: DIRECT, apps: ["com.a": BLOCK]).assignsNothing)
    }

    // MARK: Profiles

    func testProfilesCarryTheirWebsites() {
        var s = setup
        s.saveAs("Home")
        XCTAssertEqual(s.profiles.first?.sites, setup.sites)
        // A new profile starts as a copy; what is edited belongs to the profile in use.
        s.saveAs("Trip")
        s.sites = ["rai.it": "it"]
        XCTAssertEqual(s.profile, "Trip")
        XCTAssertEqual(s.saved.first { $0.name == "Home" }?.sites, setup.sites)
        XCTAssertEqual(s.saved.first { $0.name == "Trip" }?.sites, ["rai.it": "it"])
        s.use("Home")
        XCTAssertEqual(s.sites, setup.sites)
        XCTAssertEqual(s.profiles.first { $0.name == "Trip" }?.sites, ["rai.it": "it"])
        // Removing a route takes it out of the profiles' websites too.
        s.routes.removeAll { $0.id == "it" }
        XCTAssertEqual(s.profiles.first { $0.name == "Trip" }?.sites, [:])
    }

    func testAPendingSwitchKeepsAndRollsBackWebsites() {
        var s = setup
        s.saveAs("Home")
        s.saveAs("Bare")
        s.sites = [:]
        let running = s
        let id = UUID()
        s.beginProfileSwitch("Home", id: id, running: running, engine: "e")
        XCTAssertEqual(s.sites, setup.sites)
        let pending = s.pendingSwitch
        XCTAssertEqual(pending?.switched.sites, setup.sites)
        XCTAssertEqual(pending?.before?.sites, [:])
        XCTAssertEqual(pending?.previous?.sites, [:])
        // Still running the setup without websites: not applied yet.
        XCTAssertEqual(pending?.decide(current: s, running: running, refused: nil, standIn: .none, stopped: false), .waiting)
        XCTAssertEqual(pending?.decide(current: s, running: s, refused: nil, standIn: .none, stopped: false), .applied)
        var rolled = s
        pending?.rollback(&rolled, fallback: running)
        XCTAssertEqual(rolled.sites, [:])
        XCTAssertEqual(rolled.profile, "Bare")
    }

    func testGoingBackToWhatRanKeepsWebsiteEditsMadeSince() {
        var ran = setup
        ran.sites = ["example.com": "it"]
        var switched = ran
        switched.sites = ["example.com": "us"]
        var current = switched
        current.sites["new.example"] = DIRECT
        current.back(to: ran, after: switched)
        XCTAssertEqual(current.sites, ["example.com": "it", "new.example": DIRECT])
        // Plain: a website whose route is gone is blocked, not left out.
        var plain = setup
        plain.routes.removeAll { $0.id == "it" }
        plain.back(to: setup)
        XCTAssertEqual(plain.sites["example.com"], BLOCK)
        XCTAssertEqual(plain.sites["api.example.com"], "us")
    }
}
