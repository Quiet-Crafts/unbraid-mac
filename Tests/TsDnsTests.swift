import XCTest

final class TsDnsTests: XCTestCase {
    private let official = "https://controlplane.tailscale.com"
    private let headscale = "https://headscale.example.com:8443/base"

    private func resolver(_ addr: String, tailnet: Bool = false, exit: Bool = false) -> [String: Any] {
        ["addr": addr, "tailnet": tailnet, "bootstrap": [], "useWithExitNode": exit]
    }

    private func route(_ domain: String, _ resolvers: [[String: Any]] = []) -> [String: Any] {
        ["domain": domain, "resolvers": resolvers]
    }

    private func report(_ routes: [[String: Any]] = [], control: String? = nil, user: String = "userid:42",
                        suffix: String = "tail1234.ts.net", tailnet: String = "example.com") throws -> String {
        let data = try JSONSerialization.data(withJSONObject: [
            "available": true, "controlURL": control ?? official, "tailnet": tailnet, "selfUser": user,
            "magicDNS": true, "magicDNSSuffix": suffix, "routes": routes, "searchDomains": ["search.example"]
        ])
        return String(decoding: data, as: UTF8.self)
    }

    /// The app reads its saved state on the files queue, not the main actor: a saved tailnet DNS copy must decode
    /// there without tripping an actor-isolation check (the 20:00 and 21:15 crashes of the 16 Dec test builds).
    func testSavedTailnetDNSDecodesOffTheMainActor() throws {
        var setup = Setup()
        setup.home.tailscale = true
        setup.home.tsDns = try CompilerTests.previewTailnet()
        let bytes = try Setup.trustedEncoder(includeProfileSalt: true).encode(setup)
        let decoded = expectation(description: "decoded off the main actor")
        DispatchQueue(label: "app.unbraid.files.test").async {
            let back = try? Setup.trustedDecoder().decode(Setup.self, from: bytes)
            XCTAssertNotNil(back?.home.tsDns)
            decoded.fulfill()
        }
        wait(for: [decoded], timeout: 10)
    }

    func testTailnetDNSWirePublishesSynchronouslyForTheCurrentRun() throws {
        var publication = TsDns.Publication()
        let run = TsDns.Publication.Run(start: 3, watch: 4, credentials: 5, controlURL: official)
        var home = Home()
        var live: TsDns.Publication.Run? = run
        let rules = try report([route("corp.example")])
        var status = EngineWire.Tailscale(backendState: "Running", suffix: "", nodes: [])
        var backendState = ""

        // Simulate the app's status stream. The synchronous consumer owns the current observation and updates Home
        // before returning, on the same actor as the checks in Publication.receive.
        func receive(_ wire: Data, duringRead: () -> Void = {}) throws {
            let decoder = JSONDecoder()
            if let update = try? decoder.decode(EngineWire.Tailscale.self, from: wire) {
                backendState = update.backendState
            }
            if let copy = publication.receive(backendState, from: run, current: {
                live.map { ($0, home) }
            }, read: {
                duringRead()
                return (try? decoder.decode(EngineWire.TailscaleDNS.self, from: wire))?.dnsConfig
            }) {
                home.tsDns = copy
            }
        }

        try receive(JSONEncoder().encode(status)) // Older extension.
        XCTAssertNil(home.tsDns)
        let packet = try JSONEncoder().encode(EngineWire.TailscaleDNS(report: rules))
        try receive(packet) { live = nil }
        XCTAssertNil(home.tsDns)

        live = run
        try receive(packet)
        XCTAssertEqual(home.tsDns, TsDns.parse(rules))

        try receive(JSONEncoder().encode(EngineWire.TailscaleDNS(report: "{}")))
        try receive(Data(#"{"dnsConfig":42}"#.utf8))
        XCTAssertEqual(home.tsDns, TsDns.parse(rules))
        try receive(JSONEncoder().encode(EngineWire.TailscaleDNS(report: nil)))
        XCTAssertEqual(home.tsDns, TsDns.parse(rules))
        try receive(packet)
        XCTAssertEqual(home.tsDns, TsDns.parse(rules))

        status.backendState = "NeedsLogin"
        try receive(JSONEncoder().encode(status)) { XCTFail("A login request must not read DNS") }
        XCTAssertEqual(TsDns.status(home.tsDns), .unconfirmed)
        try receive(packet) { XCTFail("A late report must not reconfirm a signed-out run") }
        XCTAssertEqual(TsDns.status(home.tsDns), .unconfirmed)
    }

    func testUnavailableDNSCannotOverwriteANewerRun() throws {
        var publication = TsDns.Publication()
        let run = TsDns.Publication.Run(start: 3, watch: 4, credentials: 5, controlURL: official)
        let copy = try XCTUnwrap(TsDns.parse(report([route("corp.example")])))
        let home = Home(tsDns: copy)
        var live = run
        let marker = EngineWire.TailscaleDNS(report: nil).dnsConfig

        XCTAssertNil(publication.receive("Running", from: run, current: { (live, home) }, read: {
            live.credentials += 1
            return marker
        }))
        XCTAssertNil(publication.receive("Running", from: live, current: { (live, home) }, read: { marker }))
        var unconfirmed = home
        unconfirmed.tsDns = TsDns.publish(copy, nil, configured: nil, backendState: "NeedsLogin", live: true)
        XCTAssertEqual(unconfirmed.tsDns?.confirmed, false)
        XCTAssertNil(publication.receive("Running", from: live, current: { (live, unconfirmed) }, read: { marker }))
    }

    func testTailnetDNSIsReadOnStatusChangesAndReceivedReportsReplace() throws {
        // The host-less target cannot instantiate CommandSession or Libbox. Check the real relay's
        // scheduling branch, then exercise the two DNS frames on the receiving side.
        let file = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appending(path: "Tunnel/CommandXPC.swift")
        let source = try String(contentsOf: file, encoding: .utf8)
        let start = try XCTUnwrap(source.range(of: "private func sendStatus() -> Bool"))
        let end = try XCTUnwrap(source.range(of: "private func sendDNS(", range: start.upperBound..<source.endIndex))
        let relay = source[start.upperBound..<end.lowerBound]
        // Reads only on a changed status (a read on every update held the engine during stops, 16 Dec live).
        XCTAssertTrue(relay.contains("guard changed else { return true }"))

        let status = EngineWire.Tailscale(backendState: "Running", suffix: "tail1234.ts.net", nodes: [])
        let run = TsDns.Publication.Run(start: 3, watch: 4, credentials: 5, controlURL: official)
        var publication = TsDns.Publication()
        var home = Home()
        func receive(_ report: String) throws -> TsDns? {
            let frame = try JSONEncoder().encode(EngineWire.TailscaleDNS(report: report))
            let decoded = try JSONDecoder().decode(EngineWire.TailscaleDNS.self, from: frame)
            return publication.receive(status.backendState, from: run, current: { (run, home) }, read: { decoded.dnsConfig })
        }

        let first = try report([route("corp.example", [resolver("192.0.2.53")])])
        let second = try report([route("corp.example", [resolver("192.0.2.54")])])
        home.tsDns = try XCTUnwrap(receive(first))
        XCTAssertEqual(home.tsDns, TsDns.parse(first))
        home.tsDns = try XCTUnwrap(receive(second))
        XCTAssertEqual(home.tsDns, TsDns.parse(second))
        XCTAssertNil(try receive(second), "An unchanged report does not write setup again")
    }

    func testWatchCanUseAConfirmedRunThatAppearsAfterItOpens() {
        let run = TsDns.Publication.Run(start: 3, watch: 4, credentials: 5, controlURL: official)
        var live: TsDns.Publication.Run?
        XCTAssertNil(TsDns.Publication.Run.forWatch(run.watch, openedWith: nil, current: { live }))
        live = run
        XCTAssertEqual(TsDns.Publication.Run.forWatch(run.watch, openedWith: nil, current: { live }), run)
        live?.watch += 1
        XCTAssertNil(TsDns.Publication.Run.forWatch(run.watch, openedWith: nil, current: { live }))
        // A watch that already had a witness must not relabel old reports as belonging to a newer identity.
        live = run
        live?.credentials += 1
        XCTAssertEqual(TsDns.Publication.Run.forWatch(run.watch, openedWith: run, current: { live }), run)
    }

    func testInjectedDNSRequiresTheCurrentLiveServer() throws {
        var publication = TsDns.Publication()
        let run = TsDns.Publication.Run(start: 3, watch: 4, credentials: 5, controlURL: official)
        var home = Home()
        let rules = try report([route("corp.example")])
        var reads = 0
        let read = {
            reads += 1
            return rules
        }

        XCTAssertNil(publication.receive("Running", from: run, current: { nil }, read: read))
        var newer = run
        newer.watch += 1
        XCTAssertNil(publication.receive("Running", from: run, current: { (newer, home) }, read: read))
        home.tsControlUrl = headscale
        XCTAssertNil(publication.receive("Running", from: run, current: { (run, home) }, read: read))
        XCTAssertEqual(reads, 0)

        home.tsControlUrl = nil
        let other = try report([route("corp.example")], control: headscale)
        XCTAssertNil(publication.receive("Running", from: run, current: { (run, home) }, read: { other }))
        XCTAssertEqual(publication.receive("Running", from: run, current: { (run, home) }, read: read), TsDns.parse(rules))
        XCTAssertEqual(reads, 1)
    }

    func testInjectedDNSDiscardsAnObservationSupersededDuringRead() throws {
        let run = TsDns.Publication.Run(start: 3, watch: 4, credentials: 5, controlURL: official)
        let rules = try report([route("corp.example")])
        let home = Home()
        var changedServer = home
        changedServer.tsControlUrl = headscale
        var restarted = run
        restarted.start += 1
        var newKey = run
        newKey.credentials += 1

        for replacement: (TsDns.Publication.Run, Home)? in [nil, (restarted, home), (newKey, home), (run, changedServer)] {
            var publication = TsDns.Publication()
            var current: (TsDns.Publication.Run, Home)? = (run, home)
            XCTAssertNil(publication.receive("Running", from: run, current: { current }, read: {
                current = replacement
                return rules
            }))
            XCTAssertNil(publication.ranOn)
        }
    }

    func testInjectedDNSKeepsStickyRoutesAndMarksLoginRequestsUnconfirmed() throws {
        var publication = TsDns.Publication()
        let run = TsDns.Publication.Run(start: 3, watch: 4, credentials: 5, controlURL: official)
        var home = Home()
        let first = try report([route("corp.example", [resolver("192.0.2.53", tailnet: true)])])
        let withdrawn = try report([route("corp.example", [resolver("192.0.2.53:53")])])

        home.tsDns = try XCTUnwrap(publication.receive("Running", from: run, current: { (run, home) }, read: { first }))
        XCTAssertEqual(publication.ranOn, run)
        home.tsDns = try XCTUnwrap(publication.receive("Running", from: run, current: { (run, home) }, read: { withdrawn }))
        XCTAssertEqual(home.tsDns?.routes.first?.servers.first?.tailnet, true)
        XCTAssertNil(publication.receive("Running", from: run, current: { (run, home) }, read: { nil }))
        XCTAssertNil(publication.receive("Running", from: run, current: { (run, home) }, read: { "{}" }))

        var restarted = run
        restarted.start += 1
        for (observation, state) in [(run, "NeedsLogin"), (restarted, "NeedsMachineAuth")] {
            let doubt = try XCTUnwrap(publication.receive(state, from: observation, current: { (observation, home) }, read: {
                XCTFail("Only Running may read rules")
                return nil
            }))
            XCTAssertFalse(doubt.confirmed)
            XCTAssertEqual(doubt.routes, home.tsDns?.routes)
        }
        let empty = try report()
        XCTAssertEqual(publication.receive("Running", from: run, current: { (run, home) }, read: { empty }), TsDns.parse(empty))
    }

    func testStickyDNSDoesNotCrossControlServers() throws {
        let old = try XCTUnwrap(TsDns.parse(report([route("corp.example", [resolver("192.0.2.53", tailnet: true)])])))
        let new = try XCTUnwrap(TsDns.parse(report([route("corp.example", [resolver("192.0.2.53")])], control: headscale)))
        XCTAssertEqual(TsDns.publish(old, new, configured: headscale, backendState: "Running", live: true), new)
    }

    func testCredentialActionsClearDNSWhileRefusalsAndEquivalentServersKeepIt() throws {
        let dns = try XCTUnwrap(TsDns.parse(report([route("corp.example")], control: headscale)))
        var start = Setup()
        start.home.tsDns = dns
        start.home.tsControlUrl = headscale
        start.home.tailscale = true
        let other = "https://other.example"

        var refused = start
        refused.routes.append(Route(id: "tailnet-fixture", tsExit: "node-fixture"))
        XCTAssertFalse(refused.applyTailscaleCredentials(url: other, key: nil, pastedKey: false))
        XCTAssertEqual(refused.home.tsDns, dns)

        var same = start
        XCTAssertTrue(same.applyTailscaleCredentials(url: headscale + "/", key: nil, pastedKey: false))
        XCTAssertEqual(same.home.tsDns, dns)

        var moved = start
        XCTAssertTrue(moved.applyTailscaleCredentials(url: other, key: nil, pastedKey: false))
        XCTAssertNil(moved.home.tsDns)

        var newKey = start
        newKey.home.tsAuthKey = "fixture-key"
        XCTAssertTrue(newKey.applyTailscaleCredentials(url: headscale, key: "fixture-key", pastedKey: true))
        XCTAssertNil(newKey.home.tsDns, "Explicitly resubmitting the key replaces the node")

        var signedOut = start
        signedOut.dropTailscale()
        XCTAssertNil(signedOut.home.tsDns)
    }

    func testEditedSetupClearsDNSForNewCredentialsButKeepsItForRetirement() throws {
        let dns = try XCTUnwrap(TsDns.parse(report([route("corp.example")], control: headscale)))
        var start = Setup()
        start.home.tsControlUrl = headscale
        start.home.tsAuthKey = "fixture-first"
        start.home.tsDns = dns
        XCTAssertNil(Store.edited(start) { $0.home.tsAuthKey = "fixture-second" }.home.tsDns)
        XCTAssertNil(Store.edited(start) { $0.home.tsControlUrl = "https://other.example" }.home.tsDns)
        XCTAssertEqual(Store.edited(start) { $0.home.tsAuthKey = nil }.home.tsDns, dns)
        XCTAssertEqual(Store.edited(start) { $0.home.tsControlUrl = headscale + "/" }.home.tsDns, dns)
        XCTAssertEqual(Store.edited(start) { $0.prefs.lan.toggle() }.home.tsDns, dns)
    }

    func testTailnetDNSChangesAreRestrictive() throws {
        let dns = try XCTUnwrap(TsDns.parse(report([route("corp.example")])))
        let empty = Setup()
        var known = empty
        known.home.tsDns = dns
        var doubt = known
        doubt.home.tsDns = TsDns.publish(dns, nil, configured: nil, backendState: "NeedsLogin", live: true)
        XCTAssertTrue(LinkPicker.restricts(from: empty, to: known))
        XCTAssertTrue(LinkPicker.restricts(from: known, to: empty))
        XCTAssertTrue(LinkPicker.restricts(from: known, to: doubt))
        XCTAssertFalse(LinkPicker.restricts(from: known, to: known))
    }

    func testFailedReloadCannotReplayAnUnconfirmedTailnetDNSCopy() throws {
        let dns = try XCTUnwrap(TsDns.parse(report([route("corp.example", [resolver("100.64.0.53", tailnet: true)])])))
        var previous = Setup()
        previous.home.tailscale = true
        previous.home.tsDns = dns
        var saved = previous
        saved.home.tsDns = try XCTUnwrap(TsDns.publish(dns, nil, configured: nil, backendState: "NeedsLogin", live: true))

        let restricts = LinkPicker.restricts(from: previous, to: saved)
        XCTAssertTrue(restricts)
        XCTAssertEqual(DnsRules.effective(manual: [], tailnet: dns).first?.action,
                       .tailnet(server: "100.64.0.53"))
        XCTAssertEqual(DnsRules.effective(manual: [], tailnet: saved.home.tsDns).first?.action, .refuse)

        let afterReloadFails = Lifecycle.recovery(blocking: false, restricts: restricts, testChange: false)
        XCTAssertEqual(LinkPicker.recoverySteps(afterReloadFails, from: previous, to: saved), [.denyAll])
        let afterDenyAllFails = Lifecycle.recovery(blocking: false, restricts: restricts, testChange: false, blockerFailed: true)
        XCTAssertEqual(LinkPicker.recoverySteps(afterDenyAllFails, from: previous, to: saved), [])
    }

    func testChangedTailnetDNSCopyOrSwitchSkipsPreviousRecovery() throws {
        var previous = Setup()
        previous.home.tailscale = true
        previous.home.tsDns = try XCTUnwrap(TsDns.parse(report([route("corp.example", [resolver("100.64.0.53", tailnet: true)])])))
        var replaced = previous
        replaced.home.tsDns = try XCTUnwrap(TsDns.parse(report([route("corp.example", [resolver("100.64.0.54", tailnet: true)])])))
        var removed = previous
        removed.home.tsDns = nil
        var disabled = previous
        disabled.prefs.tailnetDns = false

        let steps: [Lifecycle.Recovery] = [.previous, .denyAll]
        for saved in [replaced, removed, disabled] {
            XCTAssertEqual(LinkPicker.recoverySteps(steps, from: previous, to: saved), [.denyAll])
        }
        XCTAssertEqual(LinkPicker.recoverySteps(steps, from: previous, to: previous), steps)
    }

    func testOfflineSnapshotRejectsRoutesTheLiveParserWouldNeverKeep() throws {
        let resolver = #"{"addr":"192.0.2.53","tailnet":true,"withExitNode":false}"#
        let invalid: [(String, String)] = [
            (official, #"{"names":".","servers":[]}"#),
            (headscale, #"{"names":"host.ts.net","servers":[],"applies":true}"#),
            (official, #"{"names":"tail1234.ts.net","servers":[\#(resolver)],"applies":true}"#),
            (official, #"{"names":"localhost","servers":[\#(resolver)],"applies":true}"#),
            (official, #"{"names":"in-addr.arpa","servers":[],"applies":false}"#),
            (official, #"{"names":"Lab.Example.","servers":[]}"#),
            (official, #"{"names":"bad..example","servers":[]}"#),
            (official, #"{"names":"lab.example","servers":[\#(Array(repeating: resolver, count: 5).joined(separator: ","))]}"#),
        ]
        for (control, route) in invalid {
            let snapshot = #"{"controlUrl":"\#(control)","tailnet":"","user":"","magicDNSSuffix":"tail1234.ts.net","routes":[\#(route)]}"#
            XCTAssertThrowsError(try JSONDecoder().decode(TsDns.self, from: Data(snapshot.utf8)), route)
        }

        let parsed = try XCTUnwrap(TsDns.parse(report([
            route("."), route("localhost", [self.resolver("192.0.2.53")]),
            route("lab.example", [self.resolver(""), self.resolver("192.0.2.53")]),
        ])))
        XCTAssertEqual(try JSONDecoder().decode(TsDns.self, from: JSONEncoder().encode(parsed)), parsed)
    }

    func testEffectiveManualSuffixesWinAndTheReportKeepsItsOwnCap() throws {
        let parent = DnsRule(names: "corp.example", server: "192.0.2.1", via: .wireGuard)
        let child = DnsRule(names: "own.shared.example", server: "192.0.2.2", via: .tailscale)
        let manual = [parent, child] + (100...129).map {
            DnsRule(names: "own\($0).example", server: "192.0.2.1", via: .wireGuard)
        }
        let entries = [route("corp.example"), route("child.corp.example"), route("shared.example"),
                       route("notcorp.example"), route("SHARED.EXAMPLE.")] + (100...369).map { route("z\($0).example") }
        let copy = try XCTUnwrap(TsDns.parse(report(entries)))
        let effective = DnsRules.effective(manual: manual, tailnet: copy)
        XCTAssertEqual(effective, DnsRules.effective(manual: manual, tailnet: TsDns.parse(try report(entries.reversed()))))
        XCTAssertEqual(effective.count, 286)
        XCTAssertEqual(Set(effective.map(\.names)).count, 286)
        XCTAssertEqual(effective.first { $0.names == parent.names }?.action, .manual(parent))
        XCTAssertEqual(effective.first { $0.names == child.names }?.action, .manual(child))
        XCTAssertEqual(effective.first { $0.names == "shared.example" }?.action, .tailnetResolver)
        XCTAssertEqual(effective.first { $0.names == "notcorp.example" }?.action, .tailnetResolver)
        XCTAssertNil(effective.first { $0.names == "child.corp.example" })
        XCTAssertNotNil(effective.first { $0.names == "z351.example" })
        XCTAssertNil(effective.first { $0.names == "z352.example" })
        XCTAssertLessThan(try XCTUnwrap(effective.firstIndex { $0.names == child.names }),
                          try XCTUnwrap(effective.firstIndex { $0.names == "shared.example" }))
        XCTAssertEqual(DnsRules.effective(manual: [parent], tailnet: nil), [.init(names: parent.names, action: .manual(parent))])
    }

    func testEffectiveUnusableTailnetResolverRefusesWithoutFallback() throws {
        let copy = try XCTUnwrap(TsDns.parse(report([
            route("example"),
            route("broken.example", [resolver("100.64.0.2:5353", tailnet: true), resolver("192.0.2.53")]),
            route("blank.example", [resolver(""), resolver("100.64.0.2", tailnet: true)]),
            route("outside.example", [resolver("2001:db8::1"), resolver("10.0.0.53"), resolver("192.0.2.53:53")]),
            route("tail.example", [resolver("100.64.0.3:53", tailnet: true), resolver("192.0.2.53")]),
        ])))
        let effective = DnsRules.effective(manual: [], tailnet: copy, hasDefaultTunnel: true)
        XCTAssertEqual(effective, [
            .init(names: "outside.example", action: .defaultTunnel(server: "192.0.2.53")),
            .init(names: "broken.example", action: .refuse),
            .init(names: "blank.example", action: .refuse),
            .init(names: "tail.example", action: .tailnet(server: "100.64.0.3")),
            .init(names: "example", action: .tailnetResolver),
        ])
        let withoutExit = DnsRules.effective(manual: [], tailnet: copy)
        XCTAssertEqual(withoutExit.first { $0.names == "outside.example" }?.action, .refuse)
    }

    func testEffectiveCarvesUnacceptedHeadscaleSuffixFromTailnetRulesOnly() throws {
        let suffix = "magic.corp.example"
        let own = DnsRule(names: "own.\(suffix)", server: "192.0.2.1", via: .wireGuard)
        let entries = [route("corp.example"), route(suffix), route("child.\(suffix)"),
                       route("another.corp.example"), route("ts.net"), route("public.ts.net")]
        let copy = try XCTUnwrap(TsDns.parse(report(entries, control: headscale, suffix: "MAGIC.CORP.EXAMPLE.")))
        XCTAssertEqual(DnsRules.effective(manual: [own], tailnet: copy), [
            .init(names: own.names, action: .manual(own)),
            .init(names: "another.corp.example", action: .tailnetResolver),
            .init(names: "corp.example", action: .tailnetResolver, excluding: suffix),
        ])
        XCTAssertEqual(DnsRules.effective(manual: [own], tailnet: copy, acceptedSuffix: "old.corp.example"),
                       DnsRules.effective(manual: [own], tailnet: copy))
        let accepted = DnsRules.effective(manual: [], tailnet: copy, acceptedSuffix: suffix)
        XCTAssertEqual(accepted, [
            .init(names: "another.corp.example", action: .tailnetResolver),
            .init(names: "corp.example", action: .tailnetResolver),
        ])
        let officialCopy = try XCTUnwrap(TsDns.parse(report([route("net"), route("extra.ts.net")])))
        XCTAssertEqual(DnsRules.effective(manual: [], tailnet: officialCopy), [
            .init(names: "net", action: .tailnetResolver),
        ])
    }

    func testEffectiveCarvesHeadscalePublicSuffixFromParentRule() throws {
        let entries = [route("uk"), route("co.uk"), route("child.co.uk")]
        let copy = try XCTUnwrap(TsDns.parse(report(entries, control: headscale, suffix: "CO.UK.")))
        XCTAssertEqual(DnsRules.effective(manual: [], tailnet: copy), [
            .init(names: "uk", action: .tailnetResolver, excluding: "co.uk"),
        ])
    }

    func testEffectiveCarvesOfficialSuffixOutsideTSNetUntilApproved() throws {
        let suffix = "magic.corp.example"
        let entries = [route("corp.example"), route(suffix), route("child.\(suffix)")]
        let copy = try XCTUnwrap(TsDns.parse(report(entries, suffix: suffix)))
        let excluded = [DnsRules.EffectiveRule(names: "corp.example", action: .tailnetResolver, excluding: suffix)]
        XCTAssertEqual(DnsRules.effective(manual: [], tailnet: copy), excluded)
        XCTAssertEqual(DnsRules.effective(manual: [], tailnet: copy, acceptedSuffix: "old.corp.example"), excluded)
        XCTAssertEqual(DnsRules.effective(manual: [], tailnet: copy, acceptedSuffix: suffix), [
            .init(names: "corp.example", action: .tailnetResolver),
        ])
    }

    func testEffectiveUnconfirmedCopyRefusesEveryEndingItWouldAnswer() throws {
        let own = DnsRule(names: "own.example", server: "192.0.2.1", via: .wireGuard)
        let routes = [route("auto.example"), route("server.example", [resolver("100.64.0.2", tailnet: true)]),
                      route("own.example"), route("child.own.example"), route("."), route("tail1234.ts.net")]
        let copy = try XCTUnwrap(TsDns.parse(report(routes)))
        let doubt = try XCTUnwrap(TsDns.publish(copy, nil, configured: nil, backendState: "NeedsLogin", live: true))
        XCTAssertEqual(DnsRules.effective(manual: [own], tailnet: doubt, hasDefaultTunnel: true), [
            .init(names: "server.example", action: .refuse),
            .init(names: "auto.example", action: .refuse),
            .init(names: own.names, action: .manual(own)),
        ])
        let reported = try XCTUnwrap(TsDns.parse(report([route("corp.example")], control: headscale, suffix: "magic.corp.example")))
        let stale = TsDns.publish(reported, nil, configured: headscale, backendState: "NeedsLogin", live: true)
        XCTAssertEqual(DnsRules.effective(manual: [], tailnet: stale), [
            .init(names: "corp.example", action: .refuse, excluding: "magic.corp.example"),
        ])
    }

    func testEffectiveRefusesExplicitReverseRoutesWithinTheirSeparateCap() throws {
        let automatic = (100...169).map { route("\($0).100.in-addr.arpa") }
        let explicit = (100...369).map { route("\($0).192.in-addr.arpa", [resolver("100.64.0.2", tailnet: true)]) }
        let ordinary = (100...369).map { route("n\($0).example") }
        let v6 = route("0.ip6.arpa", [resolver("2001:db8::1", tailnet: true)])
        let copy = try XCTUnwrap(TsDns.parse(report(automatic + explicit + ordinary + [v6])))
        let rules = DnsRules.effective(manual: [], tailnet: copy)
        XCTAssertEqual(Set(rules.filter { $0.action == .refuse }.map(\.names)),
                       Set(["0.ip6.arpa"] + (100...354).map { "\($0).192.in-addr.arpa" }))
        XCTAssertEqual(Set(rules.filter { $0.action == .tailnetResolver }.map(\.names)),
                       Set((100...355).map { "n\($0).example" }))
        XCTAssertEqual(rules.count, 512)
    }

    func testUnavailableOrDamagedReportIsNoAnswer() throws {
        for text in [nil, "", "{", "[]", #"{"available":false}"#,
                     #"{"available":true,"controlURL":"https://controlplane.tailscale.com"}"#,
                     #"{"available":true,"controlURL":"https://controlplane.tailscale.com","routes":null}"#] {
            XCTAssertNil(TsDns.parse(text))
        }
        XCTAssertNil(TsDns.parse(try report(control: " ")))
        XCTAssertNil(TsDns.parse(try report([route("corp.example", [["addr": 5]])])))
        XCTAssertNil(TsDns.parse(try report([["domain": "corp.example", "resolvers": NSNull()]])))
        XCTAssertEqual(TsDns.parse(try report())?.routes, [])
    }

    func testCompiledDNSIsUnchangedWhenRouteLessReportIsOmitted() throws {
        let parsed = try XCTUnwrap(TsDns.parse(report()))
        let confirmed = try XCTUnwrap(TsDns.publish(nil, parsed, configured: nil, backendState: "Running", live: true))
        let unconfirmed = try XCTUnwrap(TsDns.publish(confirmed, nil, configured: nil, backendState: "NeedsLogin", live: true))
        for copy in [confirmed, unconfirmed] {
            let home = Home(tailscale: true, tsSuffix: "tail1234.ts.net", tsSuffixConfirmed: true, tsDns: copy)
            let setup = Setup(routes: [], defaultRoute: DIRECT, home: home)
            let bytes = try Setup.trustedEncoder().encode(setup)
            let reopened = try Setup.trustedDecoder().decode(Setup.self, from: bytes)
            XCTAssertNil(reopened.home.tsDns)

            func input(_ setup: Setup) -> Compiler.Input {
                Compiler.Input(setup: setup, links: [:], apps: [:], selfPattern: "/unbraid",
                               tsSuffix: setup.home.tsSuffix, probe: nil, tailnetDNSEnabled: true)
            }
            XCTAssertEqual(try Compiler.compile(input(setup)), try Compiler.compile(input(reopened)))
            XCTAssertEqual(try Compiler.compile(Compiler.pausedInput(input(setup))),
                           try Compiler.compile(Compiler.pausedInput(input(reopened))))
            XCTAssertEqual(try Compiler.staleFallback(setup, selfPattern: "/unbraid", apps: [:], tailnetDNSEnabled: true),
                           try Compiler.staleFallback(reopened, selfPattern: "/unbraid", apps: [:], tailnetDNSEnabled: true))
        }
    }

    func testCanonicalRoutesKeepTheAdministratorsResolverOrder() throws {
        let copy = try XCTUnwrap(TsDns.parse(report([
            route("Corp.Example.", [resolver(" 100.64.0.2:53 ", tailnet: true, exit: true), resolver("192.0.2.53")]),
            ["domain": "LAN"], route("bad_name"), route("a.example", [[:], resolver(String(repeating: "1", count: 256))])
        ])))
        XCTAssertEqual(copy.controlURL, official)
        XCTAssertEqual(copy.tailnet, "example.com")
        XCTAssertEqual(copy.user, "userid:42")
        XCTAssertEqual(copy.routes.map(\.names), ["a.example", "corp.example", "lan"])
        XCTAssertEqual(copy.routes[0].servers, [
            .init(addr: "", tailnet: false, useWithExitNode: false),
            .init(addr: "", tailnet: false, useWithExitNode: false)
        ])
        XCTAssertEqual(copy.routes[1].servers, [
            .init(addr: "100.64.0.2:53", tailnet: true, useWithExitNode: true),
            .init(addr: "192.0.2.53", tailnet: false, useWithExitNode: false)
        ])
        XCTAssertTrue(copy.routes[2].applies)
    }

    func testRootAndRefusedRoutesAreKeptAndDuplicateSelectionIsDeterministic() throws {
        let routes = [
            route(".", []), route("localhost", [resolver("192.0.2.1")]),
            route("home.arpa", [resolver("192.0.2.1")]),
            route("LAN", [resolver("192.0.2.9")]), route("lan.", [resolver("192.0.2.1")]),
            route("tail1234.ts.net"), route("TAIL1234.ts.net.", [resolver("192.0.2.1")]),
        ]
        let copy = try XCTUnwrap(TsDns.parse(report(routes)))
        XCTAssertEqual(copy, TsDns.parse(try report(routes.reversed())))
        XCTAssertEqual(copy.routes.map(\.names), [".", "home.arpa", "lan", "localhost", "tail1234.ts.net"])
        XCTAssertEqual(copy.routes.map(\.applies), [false, true, true, false, true])
        XCTAssertEqual(copy.routes[2].servers.map(\.addr), ["192.0.2.1"])
        let explicitMagic = TsDns.parse(try report([route("tail1234.ts.net", [resolver("192.0.2.1")])]))
        XCTAssertEqual(explicitMagic?.routes.map(\.applies), [false])
    }

    func testMagicDNSSuffixRejectsExplicitResolverEvenWhenDomainIsAllowed() throws {
        let domain = "tailnet.example"
        let routes = [route(domain, [resolver("192.0.2.1")])]
        let ordinary = try XCTUnwrap(TsDns.parse(report(routes, control: headscale)))
        XCTAssertEqual(ordinary.routes.map(\.applies), [true])
        let magic = try XCTUnwrap(TsDns.parse(report(routes, control: headscale, suffix: domain)))
        XCTAssertEqual(magic.routes.map(\.applies), [false])
    }

    func testSplitDnsKeepsUpTo256DomainsOfEachSort() throws {
        let some = (100...164).map { route("n\($0).example") }
        XCTAssertEqual(try XCTUnwrap(TsDns.parse(report(some))).routes.count, 65)
        let ordinary = (100...359).map { route("n\($0).example") }
        let explicit = (100...359).map { route("\($0).192.in-addr.arpa", [resolver("192.0.2.53")]) }
        let copy = try XCTUnwrap(TsDns.parse(report(ordinary + explicit)))
        XCTAssertEqual(copy.routes.filter { !TsDns.isReverse($0.names) }.count, 256)
        XCTAssertEqual(copy.routes.filter { TsDns.isReverse($0.names) }.count, 256)
        // The extension takes all of them, as many from NetBird, and the 32 manual rules, to label the statistics.
        let entry = EngineWire.StatsRules.Entry(ending: String(repeating: "a", count: 40) + ".example.org", kind: .manual)
        let full = EngineWire.StatsRules(entries: Array(repeating: entry, count: 1056))
        XCTAssertEqual(EngineWire.StatsRules.accepted(try JSONEncoder().encode(full)), full)
        let over = EngineWire.StatsRules(entries: Array(repeating: entry, count: 1057))
        XCTAssertNil(EngineWire.StatsRules.accepted(try JSONEncoder().encode(over)))
    }

    func testReverseRoutesAreFilteredBeforeTheSeparateCaps() throws {
        let auto = (1...70).map { route("\($0).100.in-addr.arpa") } + [route("ip6.arpa")]
        let ordinary = (100...369).map { route("n\($0).example") }
        let explicit = (100...369).map { route("\($0).192.in-addr.arpa", [resolver("192.0.2.53")]) }
        let v6 = route("0.ip6.arpa", [resolver("192.0.2.53")])
        let copy = try XCTUnwrap(TsDns.parse(report(auto + explicit + ordinary + [v6])))
        XCTAssertEqual(copy.routes.count, 512)
        XCTAssertEqual(copy.routes.prefix(256).map(\.names), (100...355).map { "n\($0).example" })
        XCTAssertTrue(copy.routes.prefix(256).allSatisfy(\.applies))
        XCTAssertEqual(copy.routes.suffix(256).map(\.names), ["0.ip6.arpa"] + (100...354).map { "\($0).192.in-addr.arpa" })
        XCTAssertTrue(copy.routes.suffix(256).allSatisfy { !$0.applies && TsDns.isReverse($0.names) })
        XCTAssertTrue(TsDns.isReverse("in-addr.arpa"))
        XCTAssertFalse(TsDns.isReverse("other-in-addr.arpa"))
    }

    func testOnlyFourResolversAreKeptInOrder() throws {
        let servers = (1...6).map { resolver("192.0.2.\($0)") }
        let copy = try XCTUnwrap(TsDns.parse(report([route("corp.example", servers)])))
        XCTAssertEqual(copy.routes.first?.servers.map(\.addr), (1...4).map { "192.0.2.\($0)" })
    }

    func testOnlyOfficialControlCanApplyTSNetRoutes() throws {
        let routes = [route("tail1234.ts.net"), route("other.ts.net"), route("headscale.example"), route("ts.net")]
        for control in [official, "https://login.tailscale.com"] {
            XCTAssertEqual(TsDns.parse(try report(routes, control: control))?.routes.map(\.applies), [true, true, true, true])
        }
        for control in [headscale, "https://tailscale.com.example.com", "https://login.tailscale.com:8443",
                        "https://controlplane.tailscale.com/base", "http://login.tailscale.com"] {
            XCTAssertEqual(TsDns.parse(try report(routes, control: control))?.routes.map(\.applies), [true, false, false, false])
        }
    }

    func testAnotherControlServerNeverPublishes() throws {
        let copy = try XCTUnwrap(TsDns.parse(report([route("corp.example")], control: headscale)))
        let old = try XCTUnwrap(TsDns.parse(report([route("old.example")])))
        for configured in [nil, "https://headscale.example.com/base", "https://headscale.example.com:8443/other",
                           "https://other.example.com:8443/base"] {
            XCTAssertEqual(TsDns.publish(old, copy, configured: configured, backendState: "Running", live: true), old)
        }
        XCTAssertEqual(TsDns.publish(old, copy, configured: "https://HEADSCALE.example.com:8443/base/",
                                     backendState: "Running", live: true), copy)
    }

    func testControlComparisonChecksHTTPSHostPortAndRawPath() {
        XCTAssertTrue(TsDns.sameServer(configured: nil, reported: "HTTPS://Login.Tailscale.com.:443/"))
        XCTAssertTrue(TsDns.sameServer(configured: headscale, reported: headscale + "//"))
        XCTAssertTrue(TsDns.sameServer(configured: "https://headscale.example.com/base", reported: "https://headscale.example.com:443/base"))
        for reported in ["", "http://controlplane.tailscale.com", "https://login.tailscale.com:",
                         "https://login.tailscale.com:8443", "https://login.tailscale.com/base",
                         "https://login.tailscale.com/base?q", "https://login.tailscale.com/#some",
                         "https://test@login.tailscale.com", "https://login.tailscale.com.example.com"] {
            XCTAssertFalse(TsDns.sameServer(configured: nil, reported: reported), reported)
        }
        XCTAssertFalse(TsDns.sameServer(configured: headscale, reported: "https://headscale.example.com:8443/%62ase"))
    }

    func testLateOrUnavailableReportsLeaveTheCopyAlone() throws {
        let old = try XCTUnwrap(TsDns.parse(report([route("old.example")])))
        let changed = try XCTUnwrap(TsDns.parse(report()))
        XCTAssertNil(TsDns.publish(nil, changed, configured: nil, backendState: "Running", live: false))
        XCTAssertEqual(TsDns.publish(old, changed, configured: nil, backendState: "Running", live: false), old)
        XCTAssertEqual(TsDns.publish(old, nil, configured: nil, backendState: "NeedsLogin", live: false, lost: true), old)
        for state in ["Starting", "Stopped", "NoState", ""] {
            XCTAssertEqual(TsDns.publish(old, changed, configured: nil, backendState: state, live: true), old)
        }
        XCTAssertEqual(TsDns.publish(old, nil, configured: nil, backendState: "Running", live: true), old)
        XCTAssertEqual(TsDns.publish(old, changed, configured: nil, backendState: "Running", live: true), changed)
        XCTAssertEqual(TsDns.publish(nil, changed, configured: nil, backendState: "Running", live: true), changed)
    }

    func testNeedsLoginOnTheSameStartKeepsAnUnconfirmedCopy() throws {
        let old = try XCTUnwrap(TsDns.parse(report([route("corp.example")])))
        XCTAssertEqual(TsDns.status(nil), .off)
        XCTAssertEqual(TsDns.status(old), .confirmed)
        for state in ["NeedsLogin", "NeedsMachineAuth"] {
            let lost = TsDns.lost(ranOn: 3, starts: 3, backendState: state)
            XCTAssertTrue(lost)
            XCTAssertFalse(TsDns.lost(ranOn: 2, starts: 3, backendState: state))
            XCTAssertFalse(TsDns.lost(ranOn: nil, starts: 3, backendState: state))
            for sameStart in [false, lost] {
                let doubt = TsDns.publish(old, nil, configured: nil, backendState: state, live: true, lost: sameStart)
                XCTAssertEqual(TsDns.status(doubt), .unconfirmed)
                XCTAssertEqual(doubt?.controlURL, old.controlURL)
                XCTAssertEqual(doubt?.routes, old.routes)
                XCTAssertEqual(TsDns.publish(doubt, nil, configured: nil, backendState: state, live: true), doubt)
            }
            XCTAssertNil(TsDns.publish(nil, old, configured: nil, backendState: state, live: true))
        }
        XCTAssertFalse(TsDns.lost(ranOn: 3, starts: 3, backendState: "Stopped"))
        XCTAssertEqual(TsDns.status(TsDns.publish(old, old, configured: nil, backendState: "Running", live: true, lost: true)), .unconfirmed)
    }

    func testAWithdrawnResolverStaysOnTheTailnetForTheSameNameAndAddress() throws {
        let old = try XCTUnwrap(TsDns.parse(report([
            route("corp.example", [resolver("10.1.0.53", tailnet: true), resolver("192.0.2.53")])
        ])))
        let changed = try XCTUnwrap(TsDns.parse(report([
            route("corp.example", [resolver("10.1.0.53:53", exit: true), resolver("10.1.0.53:5353"), resolver("192.0.2.53")]),
            route("other.example", [resolver("10.1.0.53")])
        ])))
        let result = TsDns.publish(old, changed, configured: nil, backendState: "Running", live: true)
        XCTAssertEqual(result?.routes[0].servers.map(\.tailnet), [true, false, false])
        XCTAssertEqual(result?.routes[0].servers[0].addr, "10.1.0.53:53")
        XCTAssertEqual(result?.routes[0].servers[0].useWithExitNode, true)
        XCTAssertEqual(result?.routes[1].servers.first?.tailnet, false)
        XCTAssertEqual(TsDns.publish(nil, changed, configured: nil, backendState: "Running", live: true), changed)
    }

    func testDifferentOrBlankIdentityReplacesAnUnconfirmedCopy() throws {
        let old = try XCTUnwrap(TsDns.parse(report([
            route("corp.example", [resolver("10.1.0.53", tailnet: true)]), route("old.example")
        ])))
        let doubt = TsDns.publish(old, nil, configured: nil, backendState: "NeedsLogin", live: true)
        let routes = [route("corp.example", [resolver("10.1.0.53")])]
        let same = TsDns.parse(try report(routes))
        let confirmed = TsDns.publish(doubt, same, configured: nil, backendState: "Running", live: true)
        XCTAssertEqual(TsDns.status(confirmed), .confirmed)
        XCTAssertEqual(confirmed?.routes.count, 1)
        XCTAssertEqual(confirmed?.routes[0].servers.first?.tailnet, true)
        for (tailnet, user) in [("example.com", "userid:7"), ("other.example", "userid:42"),
                                ("", "userid:42"), ("example.com", " "), ("", "")] {
            let changed = TsDns.parse(try report(routes, user: user, tailnet: tailnet))
            let result = TsDns.publish(doubt, changed, configured: nil, backendState: "Running", live: true)
            XCTAssertEqual(result, changed)
            XCTAssertEqual(TsDns.status(result), .confirmed)
            XCTAssertEqual(result?.routes[0].servers.first?.tailnet, false)
        }
        let anonymous = try XCTUnwrap(TsDns.parse(report(
            [route("corp.example", [resolver("10.1.0.53", tailnet: true)])], user: "", tailnet: "")))
        let anonymousDoubt = TsDns.publish(anonymous, nil, configured: nil, backendState: "NeedsLogin", live: true)
        XCTAssertEqual(TsDns.publish(anonymousDoubt, same, configured: nil, backendState: "Running", live: true), same)
        let incoming = try XCTUnwrap(TsDns.parse(report(routes, user: "", tailnet: "")))
        XCTAssertEqual(incoming.routes[0].servers.first?.tailnet, false)
        let kept = try XCTUnwrap(TsDns.publish(old, incoming, configured: nil, backendState: "Running", live: true))
        XCTAssertEqual(kept.tailnet, incoming.tailnet)
        XCTAssertEqual(kept.user, incoming.user)
        XCTAssertEqual(kept.routes[0].servers.first?.tailnet, true)
    }
}
