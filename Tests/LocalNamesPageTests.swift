import SwiftUI
import XCTest

private let lan = DnsRule(names: "lan", server: "100.64.0.53", via: .tailscale)
private let home = DnsRule(names: "home.arpa", server: "192.168.1.1", via: .wireGuard)
private let router = WgPeer(name: "Home", privateKey: "fixture", address: ["192.168.1.2/24"], publicKey: "fixture",
                            endpoint: "router.example:51820", allowedIps: ["192.168.1.0/24"])
private var both: Setup {
    var setup = Setup()
    setup.home.tailscale = true
    setup.home.wg = router
    return setup
}
private let full = (0..<DnsRules.max).map { DnsRule(names: "rule\($0).lan", server: lan.server, via: lan.via) }

final class LocalNamesPageTextTests: XCTestCase {
    func testEmptyNoTunnelAndFull() {
        let empty = page([], both)
        XCTAssertEqual(empty.summary, "None yet")
        XCTAssertTrue(empty.isEmpty)
        XCTAssertTrue(empty.canAdd)
        let noTunnel = page([lan], Setup())
        XCTAssertFalse(noTunnel.canAdd)
        XCTAssertTrue(noTunnel.needsTunnel)
        XCTAssertEqual(noTunnel.rows.first?.status, "Tailscale isn't set up, these names won't resolve")
        let limit = page(full, both)
        XCTAssertEqual(limit.summary, "32 of yours")
        XCTAssertFalse(limit.canAdd)
        XCTAssertEqual(limit.limit, "You have 32 rules. Delete one to add another.")
    }

    func testRowsDescribeSelectedTunnelAndPause() {
        let text = page([lan, home], both, status: .stopped)
        XCTAssertEqual(text.summary, "2 of yours · 1 not working")
        XCTAssertEqual(text.rows.map(\.detail), [
            "100.64.0.53 through Tailscale · Tailscale is off, these names won't resolve",
            "192.168.1.1 through Home WireGuard · Applied"
        ])
        XCTAssertEqual(page([lan], both, status: nil).rows.first?.status, "Tailscale is starting")
        let paused = page([lan, home], both, phase: .paused)
        XCTAssertEqual(paused.rows.map(\.status), ["Applied when unbraid is on", "Applied when unbraid is on"])
        XCTAssertTrue(paused.footer.contains("While unbraid is paused, your Mac won't use these rules. They'll work again when you resume."))
        let wrongTunnel = DnsRule(names: "nas.lan", server: lan.server, via: .wireGuard)
        XCTAssertEqual(page([wrongTunnel], both).rows.first?.status,
                       "Not applied: 100.64.0.53 isn't reached through Home WireGuard")
    }

    /// a row names the rule's server and tunnel, and never says a server answered a name.
    func testRowsNameTheServerAndTunnelWithoutSayingTheyAnswered() {
        let text = page([lan, home], both)
        XCTAssertEqual(text.rows.map(\.detail), [
            "100.64.0.53 through Tailscale · Applied",
            "192.168.1.1 through Home WireGuard · Applied"
        ])
        XCTAssertFalse(text.rows.contains { $0.detail.contains("Answered") }, "\(text.rows.map(\.detail))")
    }

    func testEditorValidatesAndWarnsUsingTheInjectedRules() {
        XCTAssertEqual(editor("la n", "wrong").nameError, "Use a name ending like lan or home.arpa")
        XCTAssertEqual(editor("la n", "wrong").serverError, "Use an address like 192.168.1.1")
        XCTAssertEqual(editor("LAN.", lan.server, rules: [lan]).nameError, "You already have a rule for lan. Edit that one instead.")
        XCTAssertEqual(editor("localhost", lan.server).nameError, "This Mac's own names are never looked up, so no rule can answer them")
        XCTAssertEqual(editor("ts.net", lan.server).nameError, "Your tailnet's names are answered through Tailscale already")
        let badAddress = editor("lan", lan.server, via: .wireGuard)
        XCTAssertFalse(badAddress.canSave)
        XCTAssertEqual(badAddress.serverError, "Can't be reached through Home WireGuard. Use a server on your home network.")
        let publicName = editor("DEV.", lan.server)
        XCTAssertTrue(publicName.canSave)
        XCTAssertEqual(publicName.nameHint, "Covers every name ending in .dev, including public websites.")
        XCTAssertEqual(publicName.warning, "Every name ending in .dev would be answered by this server. Use a longer ending, such as example.dev, unless that is what you want.")
        XCTAssertEqual(publicName.change, .changed([DnsRule(names: "dev", server: lan.server, via: .tailscale)]))
    }

    func testExistingRuleCanBeEditedOrDeletedAfterItsTunnelIsRemoved() {
        let text = editor("renamed", lan.server, before: lan, rules: [lan, home], setup: Setup())
        XCTAssertEqual(text.options, [.tailscale])
        XCTAssertTrue(text.canSave)
        XCTAssertEqual(text.tunnelNote, "Tailscale isn't set up. Names ending in renamed won't resolve.")
        XCTAssertEqual(text.change, .changed([DnsRule(names: "renamed", server: lan.server, via: .tailscale), home]))
        XCTAssertEqual(text.deletion, .changed([home]))
        let gone = editor("renamed", lan.server, before: lan, rules: [home])
        XCTAssertEqual(gone.change, .refused(.gone))
        XCTAssertEqual(gone.deletion, .refused(.gone))
        XCTAssertEqual(gone.saveError, "This rule is no longer in Your rules.")
        XCTAssertFalse(gone.canSave)
    }

    func testSaveReevaluatesTheLimitAndKeepsExistingPositions() {
        let added = editor("extra", lan.server, rules: full)
        XCTAssertEqual(added.saveError, "You can keep up to 32 rules.")
        XCTAssertFalse(added.canSave)
        XCTAssertEqual(added.change, .refused(.full))
        let edited = editor("extra", lan.server, before: full[1], rules: full)
        XCTAssertTrue(edited.canSave)
        guard case .changed(let rules) = edited.change else { return XCTFail("Editing a full list should work") }
        XCTAssertEqual(rules[0], full[0])
        XCTAssertEqual(rules[1].names, "extra")
        XCTAssertEqual(Array(rules.dropFirst(2)), Array(full.dropFirst(2)))
    }

    private func page(_ rules: [DnsRule], _ setup: Setup, phase: Snapshot.Phase = .on,
                      status: TailscaleStatus? = .connected) -> LocalNamesText {
        LocalNamesText(rules: rules, setup: setup, phase: phase, tailscaleStatus: status)
    }

    private func editor(_ names: String, _ server: String, via: DnsRule.Via = .tailscale,
                        before: DnsRule? = nil, rules: [DnsRule] = [], setup: Setup = both) -> LocalNamesEditorText {
        LocalNamesEditorText(draft: .init(names: names, server: server, via: via), before: before,
                             rules: rules, setup: setup, phase: .on, tailscaleStatus: .connected)
    }
}

@MainActor
final class LocalNamesPageViewTests: XCTestCase {
    func testProductionPageShowsManualRulesAlongsideTheTailnetReport() throws {
        let report = try XCTUnwrap(TsDns.parse(
            #"{"available":true,"controlURL":"https://controlplane.tailscale.com","routes":[{"domain":"corp.example","resolvers":[]}]}"#))
        let rules = DnsRules.effective(manual: [], tailnet: report)
        let production = LocalNamesPage(setup: both, phase: .on, tailscaleStatus: .connected, report: report,
                                        effective: rules, signInWanted: false, rules: .constant([lan]),
                                        useTailnetRules: .constant(true), backTitle: "Home access",
                                        onBack: {}, onHome: {})
        hosted(production) { tree in
            tree.has("Local names", "1 of yours")
        }
        hosted(production.content) { tree in
            tree.has("From your tailnet", "Use your tailnet's rules", "corp.example", "Tailscale · Applied",
                     "1 rule from your tailnet", "Your rules", "Add Names…", "Edit lan")
            tree.lacks("Not read from Tailscale yet.")
        }

        var wireGuard = both
        wireGuard.home.tailscale = false
        let manualOnly = LocalNamesPage(setup: wireGuard, phase: .on, tailscaleStatus: nil, report: nil,
                                       effective: [], signInWanted: false, rules: .constant([home]),
                                       useTailnetRules: .constant(true), backTitle: "Home access",
                                       onBack: {}, onHome: {})
        hosted(manualOnly.content) { tree in
            tree.has("Your rules", "Add Names…", "Edit home.arpa")
            tree.lacks("From your tailnet", "Use your tailnet's rules")
        }
    }

    func testEmptyPageHasBackAddAndTailnetSection() throws {
        let back = expectation(description: "Back returns to its parent")
        let empty = page([], back: { back.fulfill() })
        try hosted(empty) { tree in
            tree.has("Local names", "None yet")
            try tree.press("Back to Home access")
            wait(for: [back], timeout: 1)
        }
        hosted(empty.content) { tree in
            tree.has("Your rules", "No Local Names", "Add Names…", "From your tailnet", "Not read from Tailscale yet.")
        }
    }

    func testNoTunnelOffersSetupInPlaceOfAdd() throws {
        let open = expectation(description: "Setup action returns to Home access")
        try hosted(page([lan], setup: Setup(), openHome: { open.fulfill() }).content) { tree in
            tree.has("Your rules", "Tailscale isn't set up, these names won't resolve", "Edit lan",
                     "Local names are answered through one of them")
            tree.lacks("Add Names…")
            try tree.press("Set up Tailscale, NetBird or a home WireGuard tunnel first")
            wait(for: [open], timeout: 1)
        }
    }

    func testPopulatedPageShowsAppliedAndOffRowsAndMacFooter() throws {
        let populated = page([home, lan], status: .stopped)
        hosted(populated) { $0.has("2 of yours · 1 not working") }
        try hosted(populated.content) { tree in
            tree.has("Your rules", "Edit home.arpa", "Edit lan",
                     "Home WireGuard · Applied", "Tailscale is off, these names won't resolve",
                     "Add Names…", "the Mac's DNS", "While unbraid is paused, your Mac won't use these rules.")
            let personal = try tree.position("Your rules")
            let tailnet = try tree.position("From your tailnet")
            XCTAssertLessThan(personal, tailnet)
        }
        hosted(page([home], phase: .paused).content) { $0.has("Applied when unbraid is on") }
    }

    func testTailnetSummaryCountsActiveRulesAndFailures() {
        let effective: [DnsRules.EffectiveRule] = [
            .init(names: "corp.example", action: .tailnetResolver),
            .init(names: "bad.example", action: .refuse)
        ]
        hosted(page([], effective: effective, useTailnetRules: true)) {
            $0.has("2 from your tailnet · 1 not working")
            $0.lacks("None yet")
        }
        hosted(page([lan], status: .stopped, effective: effective, useTailnetRules: true)) {
            $0.has("1 of yours · 2 from your tailnet · 3 not working")
        }
        hosted(page([lan], phase: .paused, effective: effective, useTailnetRules: true)) {
            $0.has("1 of yours · 2 from your tailnet")
            $0.lacks("1 of yours · 2 from your tailnet · 1 not working")
        }
        hosted(page([], effective: effective)) { $0.has("None yet") }
    }

    func testSaveActionRefusesInvalidAndStaleChangesBeforeWritingBinding() {
        var writes = 0
        var closes = 0
        let binding = Binding(get: { [home] }, set: { _ in writes += 1 })
        let invalid = LocalNamesFields(names: "la n", server: home.server, via: .wireGuard)
        let stale = LocalNamesFields(names: "lab.lan", server: lan.server, via: .tailscale)
        let invalidSheet = sheet(invalid, before: home, rules: binding, close: { closes += 1 })
        let staleSheet = sheet(stale, before: lan, rules: binding, close: { closes += 1 })
        invalidSheet.save()
        staleSheet.save()
        XCTAssertEqual(writes, 0)
        XCTAssertEqual(closes, 0)
    }

    func testConfirmedDeleteWritesOnceAndCancelDoesNotWrite() throws {
        var rules = [lan, home]
        var writes = 0
        var closes = 0
        let binding = Binding(get: { rules }, set: { rules = $0; writes += 1 })
        let report = try XCTUnwrap(TsDns.parse(#"{"available":true,"controlURL":"https://controlplane.tailscale.com","routes":[{"domain":"lan","resolvers":[]}]}"#))
        let editor = sheet(.init(names: "changed", server: lan.server, via: .tailscale),
                           before: lan, rules: binding, report: report, close: { closes += 1 })
        try hosted(editor) { try $0.press("Cancel") }
        XCTAssertEqual(rules, [lan, home])
        XCTAssertEqual(writes, 0)
        XCTAssertEqual(closes, 1)
        try hosted(editor) { tree in
            try tree.press("Delete…")
            let prompt = try deletePrompt()
            prompt.has("Your tailnet's rule (Tailscale) will be used instead.")
            try prompt.pressPromptButton("Cancel")
            XCTAssertEqual(rules, [lan, home])
            XCTAssertEqual(writes, 0)
            XCTAssertEqual(closes, 1)
        }
        try hosted(editor) { tree in
            try tree.press("Delete…")
            try deletePrompt().pressPromptButton("Delete")
        }
        XCTAssertEqual(rules, [home])
        XCTAssertEqual(writes, 1)
        XCTAssertEqual(closes, 2)
    }

    func testDeleteTakeoverUsesTheSavedRuleAndEffectiveTailnetRoutes() throws {
        let report = try XCTUnwrap(TsDns.parse(#"{"available":true,"controlURL":"https://controlplane.tailscale.com","routes":[{"domain":"lan","resolvers":[]},{"domain":"nas.lan","resolvers":[]}]}"#))
        func note(_ rules: [DnsRule], _ report: TsDns?, enabled: Bool = true) -> String? {
            LocalNamesEditorText(draft: .init(names: "edited", server: lan.server, via: .tailscale),
                                 before: lan, rules: rules, setup: both, phase: .on, tailscaleStatus: .connected,
                                 report: report, useTailnetRules: enabled).deleteWarning
        }
        XCTAssertEqual(note([lan], report), "Your tailnet's rule (Tailscale) will be used instead.")
        XCTAssertNil(note([lan], report, enabled: false))
        XCTAssertNil(note([], report))
        let refused = TsDns.publish(report, nil, configured: nil, backendState: "NeedsLogin", live: true)
        XCTAssertNil(note([lan], refused))
        let child = try XCTUnwrap(TsDns.parse(#"{"available":true,"controlURL":"https://controlplane.tailscale.com","routes":[{"domain":"nas.lan","resolvers":[]}]}"#))
        XCTAssertEqual(note([lan], child), "Your tailnet's rule for nas.lan (Tailscale) will be used instead.")
        let childManual = DnsRule(names: "nas.lan", server: lan.server, via: lan.via)
        XCTAssertNil(note([lan, childManual], child))
    }

    func testEditorInputBindingsEnforceBothLimits() {
        var names = ""
        var server = ""
        let namesInput = LocalNamesEditSheet.limited(Binding(get: { names }, set: { names = $0 }),
                                                     to: LocalNamesDraft.nameTyped)
        let serverInput = LocalNamesEditSheet.limited(Binding(get: { server }, set: { server = $0 }),
                                                      to: LocalNamesDraft.serverTyped)
        let namePrefix = String(repeating: "a", count: LocalNamesDraft.nameTyped)
        let serverPrefix = String(repeating: "1", count: 40)
        namesInput.wrappedValue = namePrefix + "extra"
        serverInput.wrappedValue = serverPrefix + "extra"
        XCTAssertEqual(names, namePrefix)
        XCTAssertEqual(server, serverPrefix)
        namesInput.wrappedValue = "office.lan"
        serverInput.wrappedValue = lan.server
        XCTAssertEqual(names, "office.lan")
        XCTAssertEqual(server, lan.server)
    }

    func testFullPageStillOffersEditing() {
        let atLimit = page(full)
        hosted(atLimit) { $0.has("32 of yours") }
        hosted(atLimit.content, height: 1900) { tree in
            tree.has("Edit rule0.lan", "You have 32 rules. Delete one to add another.")
            tree.lacks("Add Names…")
        }
    }

    func testAddSheetOffersOnlyTheConfiguredTunnelAndWritesTheBinding() throws {
        var setup = Setup()
        setup.home.wg = router
        var rules: [DnsRule] = []
        let saved = expectation(description: "Add dismissed the sheet")
        let binding = Binding(get: { rules }, set: { rules = $0 })
        let draft = LocalNamesFields(names: "HOME.ARPA.", server: home.server, via: .wireGuard)
        try hosted(sheet(draft, setup: setup, rules: binding, close: { saved.fulfill() })) { tree in
            tree.has("Add Names", "Names ending in", "Answered by", "Home WireGuard", "Cancel")
            tree.lacks("Tailscale", "Delete…")
            try tree.press("Add")
            wait(for: [saved], timeout: 1)
            XCTAssertEqual(rules, [home])
        }
    }

    func testEditingShowsErrorsAndKeepsSaveDisabled() {
        let draft = LocalNamesFields(names: "la n", server: "invalid", via: .wireGuard)
        hosted(sheet(draft, before: home, rules: .constant([home]))) { tree in
            tree.has("Edit Names", "Use a name ending like lan or home.arpa", "Use an address like 192.168.1.1", "Delete…")
            tree.enabled("Save", false)
        }
        let outside = LocalNamesFields(names: home.names, server: lan.server, via: .wireGuard)
        hosted(sheet(outside, before: home, rules: .constant([home]))) { tree in
            tree.has("Can't be reached through Home WireGuard. Use a server on your home network.")
            tree.enabled("Save", false)
        }
    }

    func testPublicWarningAllowsAddButReservedNameIsRefused() {
        hosted(sheet(.init(names: "dev", server: lan.server, via: .tailscale))) { tree in
            tree.has("Covers every name ending in .dev, including public websites.",
                     "Every name ending in .dev would be answered by this server.")
            tree.enabled("Add", true)
        }
        hosted(sheet(.init(names: "ts.net", server: lan.server, via: .tailscale))) { tree in
            tree.has("Your tailnet's names are answered through Tailscale already")
            tree.enabled("Add", false)
        }
    }

    func testEditSavesAndStaleEditShowsRefusal() throws {
        var rules = [lan, home]
        let saved = expectation(description: "Save dismissed the sheet")
        let binding = Binding(get: { rules }, set: { rules = $0 })
        let draft = LocalNamesFields(names: "lab.lan", server: lan.server, via: .tailscale)
        try hosted(sheet(draft, before: lan, rules: binding, close: { saved.fulfill() })) { tree in
            try tree.press("Save")
            wait(for: [saved], timeout: 1)
            XCTAssertEqual(rules, [DnsRule(names: "lab.lan", server: lan.server, via: .tailscale), home])
        }
        hosted(sheet(draft, before: lan, rules: binding)) { tree in
            tree.has("This rule is no longer in Your rules.")
            tree.enabled("Save", false)
        }
    }

    private func page(_ rules: [DnsRule], setup: Setup = both, phase: Snapshot.Phase = .on,
                      status: TailscaleStatus? = .connected, effective: [DnsRules.EffectiveRule] = [],
                      useTailnetRules: Bool = false, back: @escaping () -> Void = {},
                      openHome: @escaping () -> Void = {}) -> LocalNamesPage {
        LocalNamesPage(setup: setup, phase: phase, tailscaleStatus: status, report: nil, effective: effective,
                       signInWanted: false, rules: .constant(rules), useTailnetRules: .constant(useTailnetRules),
                       backTitle: "Home access", onBack: back, onHome: openHome,
                       gate: LocalNamesGate(showsManualRules: true))
    }

    private func sheet(_ draft: LocalNamesFields, before: DnsRule? = nil, setup: Setup = both,
                       rules: Binding<[DnsRule]> = .constant([]), report: TsDns? = nil,
                       close: @escaping () -> Void = {}) -> LocalNamesEditSheet {
        LocalNamesEditSheet(draft: draft, before: before, setup: setup, phase: .on,
                            tailscaleStatus: .connected, rules: rules, onClose: close,
                            report: report, useTailnetRules: report != nil)
    }

    private func deletePrompt() throws -> LocalNamesAXTree {
        let deadline = Date(timeIntervalSinceNow: 1)
        repeat {
            RunLoop.current.run(until: Date(timeIntervalSinceNow: 0.02))
            for window in NSApp.windows where window.isVisible {
                for candidate in [window.attachedSheet, window].compactMap({ $0 }) {
                    if let root = candidate.contentView {
                        let tree = LocalNamesAXTree(root)
                        if tree.hasButton("Delete"), !tree.hasButton("Delete…") { return tree }
                    }
                }
            }
        } while Date() < deadline
        return try XCTUnwrap(nil as LocalNamesAXTree?, "No accessible native delete prompt")
    }

    private func hosted<V: View>(_ view: V, height: CGFloat = 1000, check: (LocalNamesAXTree) throws -> Void) rethrows {
        let host = NSHostingView(rootView: view.environment(\.accessibilityEnabled, true))
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 660, height: height),
                              styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        host.sizingOptions = []
        window.contentView = host
        window.setContentSize(NSSize(width: 660, height: height))
        window.makeKeyAndOrderFront(nil)
        defer { window.close() }
        host.layoutSubtreeIfNeeded()
        RunLoop.current.run(until: Date(timeIntervalSinceNow: 0.02))
        host.layoutSubtreeIfNeeded()
        try check(LocalNamesAXTree(host))
    }
}

@MainActor
private struct LocalNamesAXTree {
    let nodes: [NSObject]

    init(_ host: NSObject) {
        func descendants(_ element: NSObject) -> [NSObject] {
            let children = Self.attribute("accessibilityChildren", element) as? [NSObject] ?? []
            return children.flatMap { [$0] + descendants($0) }
        }
        nodes = descendants(host)
    }

    private var captions: [String] {
        nodes.flatMap { node in
            ["accessibilityLabel", "accessibilityValue", "accessibilityHelp"].compactMap { Self.attribute($0, node) as? String }
        }
    }

    func has(_ strings: String..., file: StaticString = #filePath, line: UInt = #line) {
        for string in strings {
            XCTAssertTrue(captions.contains { $0.contains(string) }, "Missing \(string) in \(captions)", file: file, line: line)
        }
    }

    func lacks(_ strings: String..., file: StaticString = #filePath, line: UInt = #line) {
        for string in strings {
            XCTAssertFalse(captions.contains(string), "Unexpected \(string)", file: file, line: line)
        }
    }

    func position(_ string: String) throws -> Int {
        try XCTUnwrap(captions.firstIndex(of: string), "Missing section \(string)")
    }

    func enabled(_ label: String, _ expected: Bool, file: StaticString = #filePath, line: UInt = #line) {
        guard let node = button(label) else { return XCTFail("Missing button \(label) in \(captions)", file: file, line: line) }
        XCTAssertEqual(bool("isAccessibilityEnabled", node), expected, label, file: file, line: line)
    }

    func press(_ label: String) throws {
        let node = try XCTUnwrap(button(label), "Missing button \(label) in \(captions)")
        XCTAssertEqual(bool("accessibilityPerformPress", node), true, label)
    }

    func pressPromptButton(_ label: String) throws {
        let node = try XCTUnwrap(button(label), "Missing prompt button \(label)")
        _ = bool("accessibilityPerformPress", node)
    }

    func hasButton(_ label: String) -> Bool { button(label) != nil }

    private func button(_ label: String) -> NSObject? {
        nodes.first {
            Self.attribute("accessibilityRole", $0) as? String == NSAccessibility.Role.button.rawValue
                && Self.attribute("accessibilityLabel", $0) as? String == label
        }
    }

    private static func attribute(_ name: String, _ node: NSObject) -> Any? {
        let selector = NSSelectorFromString(name)
        return node.responds(to: selector) ? node.perform(selector)?.takeUnretainedValue() : nil
    }

    private func bool(_ name: String, _ node: NSObject) -> Bool? {
        let selector = NSSelectorFromString(name)
        guard node.responds(to: selector), let implementation = node.method(for: selector) else { return nil }
        typealias Getter = @convention(c) (NSObject, Selector) -> ObjCBool
        return unsafeBitCast(implementation, to: Getter.self)(node, selector).boolValue
    }
}
