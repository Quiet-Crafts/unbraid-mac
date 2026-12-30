import XCTest

/// The Local names editor's model: what one rule's draft may be, and the list a change makes of the saved rules. Nothing
/// here is shown on screen or saved; the words Android's sheets use stay in `LocalNamesDraft`'s comments.
final class LocalNamesDraftTests: XCTestCase {
    /// A home WireGuard tunnel to a router that answers its own network.
    private var router: WgPeer {
        WgPeer(name: "Home", privateKey: "p", address: ["192.168.1.201/24"], publicKey: "k", endpoint: "router.example:51820",
               allowedIps: ["192.168.0.0/16"])
    }

    /// A setup with a tailnet, with the home tunnel, with both, and with neither.
    private var tailnet: Setup { var s = Setup(); s.home.tailscale = true; return s }
    private var atHome: Setup { var s = Setup(); s.home.wg = router; return s }
    private var both: Setup { var s = tailnet; s.home.wg = router; return s }

    private let lan = DnsRule(names: "lan", server: "192.168.1.1", via: .tailscale)
    private let office = DnsRule(names: "office", server: "192.168.1.2", via: .tailscale)

    private func saved(_ rules: [DnsRule], _ s: Setup? = nil) -> Setup {
        var out = s ?? tailnet
        out.prefs.dnsRules = rules
        return out
    }

    // MARK: What the brief fails first on

    func testTheThirtyThirdRuleIsRefused() {
        var rules: [DnsRule] = []
        for i in 1...32 {
            let rule = DnsRule(names: "name\(i)", server: "192.168.1.1", via: .tailscale)
            guard case .changed(let next) = LocalNamesDraft.added(rule, to: rules) else { return XCTFail("rule \(i) was refused") }
            rules = next
        }
        XCTAssertEqual(rules.count, 32)
        XCTAssertEqual(LocalNamesDraft.added(DnsRule(names: "extra", server: "192.168.1.1", via: .tailscale), to: rules), .refused(.full))
        // An edit keeps the list's length: a full list still changes its own rules.
        guard case .changed(let edited) = LocalNamesDraft.replaced(rules[0], with: DnsRule(names: "renamed", server: "192.168.1.1", via: .tailscale), in: rules)
        else { return XCTFail("a full list refused to change its own rule") }
        XCTAssertEqual(edited.count, 32)
        XCTAssertEqual(edited.first?.names, "renamed")
    }

    func testASecondRuleForTheSameEndingIsRefused() {
        XCTAssertEqual(LocalNamesDraft.name("LAN", in: saved([lan])), .refused(.duplicate("lan")))
        // A trailing dot is how a name is written in full, not another name.
        XCTAssertEqual(LocalNamesDraft.name("LAN.", in: saved([lan])), .refused(.duplicate("lan")))
        XCTAssertEqual(LocalNamesDraft.added(DnsRule(names: "lan", server: "192.168.1.2", via: .tailscale), to: [lan]),
                       .refused(.name(.duplicate("lan"))))
        // The rule being changed is not a duplicate of itself, with or without the dot it is saved without.
        XCTAssertEqual(LocalNamesDraft.name("lan", in: saved([lan]), editing: "lan"), .usable("lan"))
        XCTAssertEqual(LocalNamesDraft.name("lan.", in: saved([lan]), editing: "lan"), .usable("lan"))
        XCTAssertEqual(LocalNamesDraft.added(office, to: [lan]), .changed([lan, office]))
    }

    func testNamesNoRuleCanHaveAreRefusedWhole() {
        let none = saved([])
        for (raw, why) in [("ts.net", DnsRules.Reserved.tailnet), ("nas.tail123.ts.net", .tailnet), ("localhost", .localhost),
                           ("mac.localhost", .localhost), ("arpa", .reverse), ("2.0.192.in-addr.arpa", .reverse)] {
            XCTAssertEqual(LocalNamesDraft.name(raw, in: none), .refused(.reserved(why)), raw)
        }
        // The home's own reverse name, and every other ending, is a name a rule answers.
        for raw in ["home.arpa", "lan", "internal", "corp.example", "fritz.box"] {
            XCTAssertEqual(LocalNamesDraft.name(raw, in: none), .usable(raw), raw)
        }
        // Nothing that isn't a name at all; the field says so rather than shortening it.
        XCTAssertEqual(LocalNamesDraft.name("", in: none), .empty)
        XCTAssertEqual(LocalNamesDraft.name("   ", in: none), .empty)
        XCTAssertEqual(LocalNamesDraft.name("la n", in: none), .refused(.spelling))
        XCTAssertEqual(LocalNamesDraft.name("a." + String(repeating: "b", count: 64), in: none), .refused(.spelling))
    }

    func testOnlyWhatAndroidCallsBlankCountsAsNothingTyped() {
        let none = saved([])
        // Android's isBlank() is Kotlin's Char.isWhitespace: Java's four separator controls are blank, and a next-line
        // character and a zero-width space are not. Foundation's set differs on exactly those six, so a field that only
        // looks for whitespace says "a name" where Android says nothing is typed, and the other way round.
        for raw in ["\u{001C}", "\u{001D}", "\u{001E}", "\u{001F}", "\u{001C}\u{001F}", " \t\r\n", "\u{00A0}", "\u{3000}"] {
            XCTAssertEqual(LocalNamesDraft.name(raw, in: none), .empty, raw.debugDescription)
            XCTAssertEqual(LocalNamesDraft.server(raw, name: "", via: .tailscale, in: tailnet), .empty, raw.debugDescription)
            XCTAssertNil(LocalNamesDraft.warning(raw), raw.debugDescription)
        }
        for raw in ["\u{0085}", "\u{200B}"] {
            XCTAssertEqual(LocalNamesDraft.name(raw, in: none), .refused(.spelling), raw.debugDescription)
        }
        XCTAssertEqual(LocalNamesDraft.server("\u{200B}", name: "", via: .tailscale, in: tailnet), .refused(.spelling))
    }

    func testAPublicSingleLabelWarnsAndStillSaves() {
        let none = saved([])
        // The names here are the field's own, written out: a normalization the model got wrong would show, not cancel out.
        for (raw, names) in [("com", "com"), ("NL", "nl"), ("io", "io")] {
            XCTAssertEqual(LocalNamesDraft.warning(raw), .publicEnding(names), raw)
            // A warning never stands in the way of a save.
            XCTAssertEqual(LocalNamesDraft.name(raw, in: none), .usable(names), raw)
            XCTAssertTrue(LocalNamesDraft.ready(raw, "192.168.1.1", via: .tailscale, in: tailnet), raw)
        }
        // The home's own endings answer its names: nothing to say.
        for local in ["lan", "home", "internal", "corp.example", "home.arpa", "example.com"] {
            XCTAssertNil(LocalNamesDraft.warning(local), local)
        }
        XCTAssertNil(LocalNamesDraft.warning(""), "nothing typed yet")
    }

    func testARefusedEditLeavesTheListAsItWas() {
        let rules = [lan, office]
        // Another rule arrived while the sheet was open (a restore, another window) and holds these names now.
        let taken = DnsRule(names: "office", server: "192.168.1.9", via: .tailscale)
        XCTAssertEqual(LocalNamesDraft.replaced(lan, with: taken, in: rules), .refused(.name(.duplicate("office"))))
        // A rule deleted elsewhere leaves nothing to change, move or remove.
        XCTAssertEqual(LocalNamesDraft.replaced(lan, with: taken, in: [office]), .refused(.gone))
        XCTAssertEqual(LocalNamesDraft.removed(lan, from: [office]), .refused(.gone))
        XCTAssertEqual(LocalNamesDraft.moved(lan, to: 0, in: [office]), .refused(.gone))
        // And a rule no setup may hold never takes one's place.
        XCTAssertEqual(LocalNamesDraft.replaced(lan, with: DnsRule(names: "ts.net", server: "192.168.1.1", via: .tailscale), in: rules),
                       .refused(.name(.reserved(.tailnet))))
    }

    // MARK: A change to the list, and the fields a sheet checks

    func testAChangeMakesTheListThePageSaves() {
        let printer = DnsRule(names: "printer", server: "192.168.1.1", via: .tailscale)
        XCTAssertEqual(LocalNamesDraft.added(office, to: [lan]), .changed([lan, office]))
        // An edit keeps where it sat; a removal leaves the others as they were; a move keeps every rule.
        XCTAssertEqual(LocalNamesDraft.replaced(lan, with: printer, in: [lan, office]), .changed([printer, office]))
        XCTAssertEqual(LocalNamesDraft.removed(office, from: [lan, office]), .changed([lan]))
        XCTAssertEqual(LocalNamesDraft.moved(office, to: 0, in: [lan, office]), .changed([office, lan]))
        XCTAssertEqual(LocalNamesDraft.moved(lan, to: 1, in: [lan, office]), .changed([office, lan]))
        // An index past either end stops at that end.
        XCTAssertEqual(LocalNamesDraft.moved(lan, to: 9, in: [lan, office]), .changed([office, lan]))
        XCTAssertEqual(LocalNamesDraft.moved(lan, to: -3, in: [lan, office]), .changed([lan, office]))
    }

    func testTheSheetsOfferOnlyTunnelsThisSetupHas() {
        XCTAssertEqual(LocalNamesDraft.tunnels(Setup()), [])
        XCTAssertEqual(LocalNamesDraft.tunnels(tailnet), [.tailscale])
        XCTAssertEqual(LocalNamesDraft.tunnels(atHome), [.wireGuard])
        XCTAssertEqual(LocalNamesDraft.tunnels(both), [.tailscale, .wireGuard])
    }

    func testAnAddressASheetCannotUseSaysWhy() {
        XCTAssertEqual(LocalNamesDraft.server("", name: "lan", via: .tailscale, in: tailnet), .empty)
        for raw in ["1.1.1", "192.168.1.1:53", "192.168.1.1000", "100.100.100.100", "0.0.0.0", "127.0.0.1", "224.0.0.1",
                    "255.255.255.255", "192.168.1.1 192.168.1.1"] {
            XCTAssertEqual(LocalNamesDraft.server(raw, name: "lan", via: .tailscale, in: tailnet), .refused(.spelling), raw)
        }
        XCTAssertEqual(LocalNamesDraft.server("192.168.1.1", name: "lan", via: .tailscale, in: tailnet), .usable("192.168.1.1"))
        // The tunnel picked has to be one this setup has, whichever other one could carry that address.
        XCTAssertEqual(LocalNamesDraft.server("192.168.1.1", name: "lan", via: .wireGuard, in: tailnet), .refused(.unreachable(.wireGuard)))
        XCTAssertEqual(LocalNamesDraft.server("192.168.1.1", name: "lan", via: .tailscale, in: atHome), .refused(.unreachable(.tailscale)))
        XCTAssertEqual(LocalNamesDraft.server("192.168.1.1", name: "lan", via: .wireGuard, in: both), .usable("192.168.1.1"))
        // No name to answer yet: the names field says why, so nothing is claimed about the address.
        XCTAssertEqual(LocalNamesDraft.server("192.168.1.1", name: "la n", via: .wireGuard, in: tailnet), .usable("192.168.1.1"))
    }

    func testASheetSavesOnlyWithANameAnAddressATunnelAndNoRefusal() {
        XCTAssertTrue(LocalNamesDraft.ready("lan", "192.168.1.1", via: .tailscale, in: tailnet))
        XCTAssertFalse(LocalNamesDraft.ready("", "192.168.1.1", via: .tailscale, in: tailnet))
        XCTAssertFalse(LocalNamesDraft.ready("lan", "", via: .tailscale, in: tailnet))
        XCTAssertFalse(LocalNamesDraft.ready("lan", "192.168.1.1", via: .tailscale, in: Setup()), "no tunnel at all")
        XCTAssertFalse(LocalNamesDraft.ready("lan", "192.168.1.1", via: .tailscale, in: saved([lan])), "a rule has these names")
        XCTAssertTrue(LocalNamesDraft.ready("lan", "192.168.1.1", via: .tailscale, in: saved([lan]), editing: "lan"))
        // A rule whose tunnel has gone can still be renamed: its own address and tunnel are not checked again.
        XCTAssertTrue(LocalNamesDraft.ready("printer", "192.168.1.1", via: .tailscale, in: saved([lan], atHome), editing: "lan", before: lan))
        // Another address, or another tunnel, is checked like a new rule's, also on a rule that doesn't work today.
        XCTAssertFalse(LocalNamesDraft.ready("lan", "192.168.1.9", via: .tailscale, in: saved([lan], atHome), editing: "lan", before: lan))
        XCTAssertFalse(LocalNamesDraft.ready("lan", "192.168.1.1", via: .wireGuard, in: saved([lan]), editing: "lan", before: lan))
    }

    func testARuleIsNotAddedUnlessASaveWouldKeepIt() {
        for (rule, why) in [(DnsRule(names: "LAN", server: "192.168.1.1", via: .tailscale), LocalNamesDraft.Refusal.name(.spelling)),
                            (DnsRule(names: "", server: "192.168.1.1", via: .tailscale), .name(.spelling)),
                            (DnsRule(names: "ts.net", server: "192.168.1.1", via: .tailscale), .name(.reserved(.tailnet))),
                            (DnsRule(names: "arpa", server: "192.168.1.1", via: .tailscale), .name(.reserved(.reverse))),
                            (DnsRule(names: "lan", server: "1.1.1", via: .tailscale), .server(.spelling)),
                            (DnsRule(names: "lan", server: "100.100.100.100", via: .tailscale), .server(.spelling))] {
            XCTAssertEqual(LocalNamesDraft.added(rule, to: []), .refused(why), rule.names + " " + rule.server)
        }
        XCTAssertNil(LocalNamesDraft.shape(lan))
        // What it does add, a save keeps: the list reads back as `DnsRules.validStored` writes it.
        guard case .changed(let rules) = LocalNamesDraft.added(lan, to: []) else { return XCTFail("lan was refused") }
        XCTAssertTrue(DnsRules.validStored(rules))
    }

    func testTheFieldsTakeAPastedValueWhole() {
        // Two more characters than a name can have, 40 of address: nothing is cut into a shape that happens to be valid.
        // What arrives is refused by the field's own check, never shortened.
        XCTAssertEqual(LocalNamesDraft.nameTyped, 255)
        XCTAssertEqual(LocalNamesDraft.serverTyped, 40)
        XCTAssertEqual(LocalNamesDraft.name(String(repeating: "a", count: 64), in: saved([])), .refused(.spelling))
        XCTAssertEqual(LocalNamesDraft.server(String(repeating: "1", count: 40), name: "lan", via: .tailscale, in: tailnet),
                       .refused(.spelling))
    }

    func testALongNameIsNeverCutToAnotherName() {
        let label = { (c: String, n: Int) in String(repeating: c, count: n) }
        let longest = [label("a", 63), label("b", 63), label("c", 63), label("d", 61)].joined(separator: ".")
        let cut = { (s: String) in String(s.prefix(LocalNamesDraft.nameTyped)) }
        // Two labels, longer together than one may be: kept whole.
        let two = label("a", 40) + "." + label("b", 40)
        XCTAssertEqual(LocalNamesDraft.name(cut(two), in: saved([])), .usable(two))
        XCTAssertEqual(LocalNamesDraft.name(cut(longest + "."), in: saved([])), .usable(longest))
        // Cut right after a dot, what is left is still too long to be a name.
        XCTAssertEqual(LocalNamesDraft.name(cut(longest + ".example"), in: saved([])), .refused(.spelling))
    }
}
