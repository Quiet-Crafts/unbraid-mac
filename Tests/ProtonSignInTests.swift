import AppKit
import SwiftUI
import Synchronization
import Security
import XCTest

@MainActor
final class ProtonSignInPresenterTests: XCTestCase {
    func testCredentialsClearOnSubmitErrorAndDismiss() async throws {
        let flow = protonFlow([.init(.info, status: 422, #"{"Code":8002}"#)])
        flow.start()
        flow.username = "   "
        flow.password = "synthetic-password"
        XCTAssertFalse(flow.canSignIn)
        flow.username = "fixture"
        XCTAssertTrue(flow.canSignIn)
        flow.submitPassword()
        XCTAssertTrue(flow.password.isEmpty)
        try await waitFor { flow.state == .error(.invalidCredentials) }
        XCTAssertTrue(flow.password.isEmpty)
        flow.backToForm()
        XCTAssertEqual(flow.username, "fixture")
        flow.password = "another-fixture"
        flow.dismiss()
        XCTAssertTrue(flow.password.isEmpty)
        XCTAssertTrue(flow.username.isEmpty)
        XCTAssertEqual(flow.state, .entry)
    }

    func testEmptyUnauthorizedBeforeSessionShowsSignInError() async throws {
        for steps: [ProtonSignInScript.Step] in [
            [.init(.info, status: 401, "")],
            [.challenge, .init(.signIn, status: 401, "")]
        ] {
            let flow = protonFlow(steps)
            submitPassword(flow)
            try await waitFor { !flow.isWorking }
            XCTAssertEqual(flow.state, .error(.httpStatus(401)))
        }
    }

    func testRetryableCodeErrorsUseSamePendingSession() async throws {
        let script = ProtonSignInScript([
            .challenge, .pending,
            .init(.verifyCode, status: 422, #"{"Code":8002}"#),
            .init(.verifyCode, status: 503, ""),
            .init(.verifyCode, #"{"Code":1000,"Scope":"vpn"}"#),
            .init(.end, status: 204, "")
        ])
        let flow = protonFlow(script)
        defer { flow.dismiss() }
        submitPassword(flow)
        try await waitFor { flow.state == .code(nil) }
        flow.setCode("12345")
        XCTAssertFalse(flow.canVerify)
        flow.submitCode()
        flow.setCode("１２３４５６")
        XCTAssertFalse(flow.canVerify)
        flow.setCode("12 3456x7")
        XCTAssertEqual(flow.code, "123456")
        XCTAssertTrue(flow.canVerify)
        flow.submitCode()
        XCTAssertTrue(flow.code.isEmpty)
        try await waitFor { flow.state == .code(.rejected) }
        XCTAssertFalse(flow.canVerify)
        flow.setCode("234567")
        flow.submitCode()
        XCTAssertEqual(flow.state, .code(nil))
        XCTAssertFalse(flow.isAwaitingCode)
        try await waitFor { flow.state == .code(.temporarilyUnavailable) }
        flow.setCode("345678")
        flow.submitCode()
        try await waitFor { flow.state == .signed }
        flow.dismiss()
        try await waitFor { !flow.isWorking }
        let codes = await script.codes
        let pendingUIDs = await script.pendingUIDs
        XCTAssertEqual(codes, ["123456", "234567", "345678"])
        XCTAssertEqual(pendingUIDs, Array(repeating: "fixture-uid", count: 3))
        let endpoints = await script.endpoints
        XCTAssertEqual(endpoints, [.info, .signIn, .verifyCode, .verifyCode, .verifyCode, .end])
    }

    func testDismissDuringCodeRevokesAndClearsWithoutLateState() async throws {
        let script = ProtonSignInScript([.challenge, .pending, .init(.end, status: 204, "")])
        let flow = protonFlow(script)
        defer { flow.dismiss() }
        submitPassword(flow)
        try await waitFor { flow.state == .code(nil) }
        flow.setCode("123")
        flow.dismiss()
        try await waitFor { !flow.isWorking }
        XCTAssertEqual(flow.state, .entry)
        XCTAssertTrue(flow.code.isEmpty)
        XCTAssertTrue(flow.password.isEmpty)
        let endpoints = await script.endpoints
        XCTAssertEqual(endpoints, [.info, .signIn, .end])
    }
}

@MainActor
final class ProtonSignInSheetTests: XCTestCase {
    func testHostedEntryAndPassword() async throws {
        let flow = protonFlow([])
        try await hosted(flow) { nodes in
            nodes.has("Sign In for Proton's Server List", "WireGuard key imported", "Kept out of screen sharing")
            try nodes.press("Sign In")
            try await waitFor { flow.state == .signIn }
            try await Task.sleep(for: .milliseconds(50))
            nodes.has("Sign in to Proton", "Your password is never saved.", "Proton username or email", "Proton password")
            try nodes.enabled("Sign In", false)
            let fixture = "synthetic-password"
            flow.password = fixture
            try await Task.sleep(for: .milliseconds(50))
            try nodes.secures("Proton password", containing: fixture)
        }
    }

    func testHostedCodeAndRetry() async throws {
        let flow = protonFlow([.challenge, .pending, .init(.verifyCode, status: 422, #"{"Code":8002}"#),
                               .init(.end, status: 204, "")])
        defer { flow.dismiss() }
        submitPassword(flow)
        try await waitFor { flow.state == .code(nil) }
        try await hosted(flow) { nodes in
            nodes.has("Two-factor authentication", "Enter the six-digit code from your authenticator app.")
            try nodes.enabled("Verify", false)
            let fixture = "123456"
            flow.setCode(fixture)
            try await Task.sleep(for: .milliseconds(50))
            try nodes.secures("One-time code", containing: fixture)
            try nodes.enabled("Verify", true)
            try nodes.press("Verify")
            try await waitFor { flow.state == .code(.rejected) }
            try await Task.sleep(for: .milliseconds(50))
            nodes.has("That code didn't work.")
            try nodes.enabled("Verify", false)
        }
    }

    func testHostedErrorAndHumanCheck() async throws {
        for (apiCode, state, title, detail) in [
            (8002, ProtonSignInFlow.State.error(.invalidCredentials), "Couldn't sign in to Proton", "didn't accept that username or password"),
            (9001, .human, "Human verification required", "Sign in at protonvpn.com in a browser")
        ] {
            let flow = protonFlow([.init(.info, status: 422, "{\"Code\":\(apiCode)}")])
            submitPassword(flow)
            try await waitFor { flow.state == state }
            try await hosted(flow) { nodes in
                nodes.has(title, detail)
                try nodes.enabled("Try Again", true)
            }
        }
    }

    func testHostedHardwareKeyExplainsVPNAPILimitation() async throws {
        let flow = protonFlow([
            .challenge,
            .init(.signIn, #"{"Code":1000,"ServerProof":"Yw==","UID":"fixture-uid","AccessToken":"fixture-access","TwoFactor":2}"#),
            .init(.end, status: 204, "")
        ])
        submitPassword(flow)
        try await waitFor { flow.state == .error(.unsupportedSecondFactor) }
        try await hosted(flow) { nodes in
            nodes.has("security key, which Proton's VPN API won't take",
                      "Add an authenticator app at account.protonvpn.com and try again.")
        }
    }

    func testHostedEndedAndSigned() async throws {
        let ended = protonFlow([.challenge, .pending, .init(.verifyCode, status: 401, "")])
        defer { ended.dismiss() }
        submitPassword(ended)
        try await waitFor { ended.state == .code(nil) }
        ended.setCode("123456")
        ended.submitCode()
        try await waitFor { ended.state == .ended }
        try await hosted(ended) { nodes in
            nodes.has("Proton session ended", "Sign in again to update its server list.")
            try nodes.enabled("Sign In Again", true)
        }

        let signed = protonFlow([.challenge, .init(.signIn, ProtonSignInScript.authorized), .init(.end, status: 204, "")])
        defer { signed.dismiss() }
        submitPassword(signed)
        try await waitFor { signed.state == .signed }
        try await hosted(signed) { nodes in
            nodes.has("Signed in to Proton")
            try nodes.enabled("Done", true)
        }
    }

    // Live bug 2026-12-17: Settings opened an empty sheet with no Cancel, which blocked the window.
    func testSettingsPresenterShowsTheSheetItOpens() async throws {
        let flow = protonFlow([])
        let host = NSHostingView(rootView: ProtonPresenterHost(make: { flow }).environment(\.accessibilityEnabled, true))
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 540, height: 360),
                              styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = host
        window.makeKeyAndOrderFront(nil)
        defer { window.attachedSheet.map { window.endSheet($0) }; window.contentView = nil; window.close() }
        host.layoutSubtreeIfNeeded()
        try await Task.sleep(for: .milliseconds(50))
        try ProtonAX(root: host).press("Open")
        try await waitFor { window.attachedSheet?.contentView != nil }
        try await Task.sleep(for: .milliseconds(200))
        let sheet = try XCTUnwrap(window.attachedSheet?.contentView)
        sheet.layoutSubtreeIfNeeded()
        let nodes = ProtonAX(root: sheet)
        nodes.has("Sign In for Proton's Server List", "Kept out of screen sharing")
        try nodes.enabled("Cancel", true)
        try nodes.press("Cancel")
        try await waitFor { window.attachedSheet == nil }
        try ProtonAX(root: host).press("Open")
        try await waitFor { window.attachedSheet?.contentView != nil }
        try await Task.sleep(for: .milliseconds(200))
        ProtonAX(root: try XCTUnwrap(window.attachedSheet?.contentView)).has("Sign In for Proton's Server List")
    }

    private func hosted(_ flow: ProtonSignInFlow, check: (ProtonAX) async throws -> Void) async throws {
        let host = NSHostingView(rootView: ProtonSignInSheet(flow: flow).environment(\.accessibilityEnabled, true))
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 540, height: 360),
                              styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = host
        window.makeKeyAndOrderFront(nil)
        defer { window.contentView = nil; window.close() }
        host.layoutSubtreeIfNeeded()
        try await Task.sleep(for: .milliseconds(50))
        host.layoutSubtreeIfNeeded()
        if !UserDefaults.standard.bool(forKey: "debugAllowCapture") {
            XCTAssertEqual(window.sharingType, .none)
        }
        try await check(ProtonAX(root: host))
    }
}

/// Opens the sheet the way Settings does: nothing else on the page reads the flow.
private struct ProtonPresenterHost: View {
    let make: () -> ProtonSignInFlow
    @State private var flow: ProtonSignInFlow?

    var body: some View {
        Button("Open") { flow = make() }
            .frame(width: 540, height: 360)
            .protonSignInSheet($flow)
    }
}

@MainActor
private struct ProtonAX {
    let root: NSObject

    func has(_ labels: String...) {
        let captions = descendants(root).flatMap { node in
            ["accessibilityLabel", "accessibilityValue"].compactMap { attribute($0, node) as? String }
        }
        for label in labels {
            XCTAssertTrue(captions.contains { $0.contains(label) }, "Missing \(label)")
        }
    }

    func secures(_ label: String, containing fixture: String) throws {
        let nodes = descendants(root)
        // Both forms place the secret after any other text field in accessibility order.
        let field = try XCTUnwrap(nodes.last {
            attribute("accessibilityRole", $0) as? String == NSAccessibility.Role.textField.rawValue
        }, "Missing field \(label)")
        XCTAssertEqual(attribute("accessibilitySubrole", field) as? String,
                       NSAccessibility.Subrole.secureTextField.rawValue, label)

        let exposesFixture = ([root] + nodes).contains { node in
            ["accessibilityLabel", "accessibilityValue", "accessibilityTitle",
             "accessibilityHelp", "accessibilitySelectedText", "accessibilityValueDescription"].contains { name in
                (attribute(name, node) as? String)?.contains(fixture) == true
            }
        }
        XCTAssertFalse(exposesFixture, "\(label) exposes its contents through accessibility")
    }

    func enabled(_ label: String, _ expected: Bool) throws {
        XCTAssertEqual(boolean("isAccessibilityEnabled", try button(label)), expected, label)
    }

    func press(_ label: String) throws {
        XCTAssertTrue(boolean("accessibilityPerformPress", try button(label)), label)
    }

    private func button(_ label: String) throws -> NSObject {
        try XCTUnwrap(descendants(root).first {
            attribute("accessibilityRole", $0) as? String == NSAccessibility.Role.button.rawValue
                && attribute("accessibilityLabel", $0) as? String == label
        }, "Missing button \(label)")
    }

    private func descendants(_ node: NSObject) -> [NSObject] {
        let children = attribute("accessibilityChildren", node) as? [NSObject] ?? []
        return children.flatMap { [$0] + descendants($0) }
    }

    private func attribute(_ name: String, _ node: NSObject) -> Any? {
        let selector = NSSelectorFromString(name)
        return node.responds(to: selector) ? node.perform(selector)?.takeUnretainedValue() : nil
    }

    private func boolean(_ name: String, _ node: NSObject) -> Bool {
        let selector = NSSelectorFromString(name)
        guard node.responds(to: selector), let implementation = node.method(for: selector) else { return false }
        typealias Getter = @convention(c) (NSObject, Selector) -> ObjCBool
        return unsafeBitCast(implementation, to: Getter.self)(node, selector).boolValue
    }
}

private actor ProtonSignInScript {
    struct Step: Sendable {
        let endpoint: ProtonAuth.Endpoint
        let response: ProtonAuth.Response

        init(_ endpoint: ProtonAuth.Endpoint, status: Int = 200, _ json: String) {
            self.endpoint = endpoint
            response = .init(status: status, body: Data(json.utf8))
        }

        static let challenge = Step(.info, #"{"Code":1000,"Version":4,"Salt":"fixture","Modulus":"fixture","ServerEphemeral":"fixture","SRPSession":"fixture"}"#)
        static let pending = Step(.signIn, #"{"Code":1000,"ServerProof":"Yw==","UID":"fixture-uid","AccessToken":"fixture-access","TwoFactor":1}"#)
    }

    static let authorized = #"{"Code":1000,"ServerProof":"Yw==","UID":"fixture-uid","AccessToken":"fixture-access","Scope":"vpn"}"#
    private var steps: [Step]
    private(set) var endpoints: [ProtonAuth.Endpoint] = []
    private(set) var codes: [String] = []
    private(set) var pendingUIDs: [String] = []

    init(_ steps: [Step]) { self.steps = steps }

    func send(_ request: ProtonAuth.Request) throws -> ProtonAuth.Response {
        endpoints.append(request.endpoint)
        if request.endpoint == .verifyCode {
            codes.append(request.fields["TwoFactorCode"] ?? "")
            pendingUIDs.append(request.headers["x-pm-uid"] ?? "")
        }
        guard steps.first?.endpoint == request.endpoint else {
            XCTFail("Unexpected request endpoint: \(request.endpoint)")
            throw ProtonAuth.Failure.unexpectedReply
        }
        return steps.removeFirst().response
    }
}

@MainActor
private func protonFlow(_ steps: [ProtonSignInScript.Step]) -> ProtonSignInFlow {
    protonFlow(ProtonSignInScript(steps))
}

@MainActor
private func protonFlow(_ script: ProtonSignInScript) -> ProtonSignInFlow {
    ProtonSignInFlow(auth: ProtonAuth(transport: { try await script.send($0) }, proof: { _, _ in
        .init(clientEphemeral: "YQ==", clientProof: "Yg==", expectedServerProof: "Yw==")
    }))
}

@MainActor
private func submitPassword(_ flow: ProtonSignInFlow) {
    flow.start()
    flow.username = "fixture"
    flow.password = "synthetic-password"
    flow.submitPassword()
}

@MainActor
private func waitFor(_ predicate: () -> Bool) async throws {
    for _ in 0..<200 {
        if predicate() { return }
        try await Task.sleep(for: .milliseconds(10))
    }
    throw ProtonTestFailure.timedOut
}

private enum ProtonTestFailure: Error { case timedOut }

@MainActor
final class ProtonSetupTests: XCTestCase {
    func testEnabledSetupSignInLoadsPlanAndKeepsCredential() async throws {
        let fixture = ProtonSetupFixture([.challenge, .storable, .plan, .logicals])
        let account = UUID()
        let flow = try XCTUnwrap(fixture.setup.signIn(for: account, stillCurrent: { true }))
        submitPassword(flow)
        try await waitFor { flow.state == .signed || !flow.isWorking }
        XCTAssertEqual(flow.state, .signed)
        flow.dismiss()
        XCTAssertNotNil(try fixture.store.load(for: account))
        let directory = try XCTUnwrap(fixture.setup.directory.catalogue(for: account))
        XCTAssertEqual(directory.countries.map(\.name), ["United Kingdom"])
        let source = try XCTUnwrap(fixture.setup.sourceText(thirdParty: true))
        XCTAssertEqual(source.title, "Proton's server list · Plus plan")
        XCTAssertEqual(source.browseAction?.source, .thirdParty)
        XCTAssertNil(fixture.setup.sourceText(thirdParty: false)?.browseAction)
        XCTAssertEqual(fixture.setup.sourceText(thirdParty: true, browsing: .thirdParty)?.source, .thirdParty)
        let location = ProtonSetup.location(directory.initialLocation, source: source.source)
        XCTAssertEqual(location.group, "protonDirect")
        XCTAssertNil(location.proto)
        let endpoints = await fixture.script.endpoints
        XCTAssertEqual(endpoints, [.info, .signIn, .plan, .logicals])
    }

    func testEnabledSetupRequiresCodeAndClearsPasswordOnRefusal() async throws {
        let fixture = ProtonSetupFixture([.challenge, .storablePending,
            .init(.verifyCode, status: 422, #"{"Code":8002}"#),
            .init(.verifyCode, #"{"Code":1000,"Scope":"vpn"}"#), .plan, .logicals])
        let account = UUID()
        let flow = try XCTUnwrap(fixture.setup.signIn(for: account, stillCurrent: { true }))
        submitPassword(flow)
        XCTAssertTrue(flow.password.isEmpty)
        try await waitFor { flow.isAwaitingCode }
        XCTAssertNil(try fixture.store.load(for: account))
        flow.setCode("123456")
        flow.submitCode()
        try await waitFor { flow.state == .code(.rejected) }
        XCTAssertTrue(flow.password.isEmpty)
        XCTAssertTrue(flow.code.isEmpty)
        XCTAssertNil(try fixture.store.load(for: account))
        flow.setCode("234567")
        flow.submitCode()
        try await waitFor { flow.state == .signed || !flow.isWorking }
        XCTAssertEqual(flow.state, .signed)
        XCTAssertNotNil(try fixture.store.load(for: account))

        let refused = ProtonSetupFixture([.init(.info, status: 422, #"{"Code":9001}"#)])
        let errorFlow = try XCTUnwrap(refused.setup.signIn(for: account, stillCurrent: { true }))
        submitPassword(errorFlow)
        try await waitFor { !errorFlow.isWorking }
        XCTAssertEqual(errorFlow.state, .human)
        XCTAssertTrue(errorFlow.password.isEmpty)
        XCTAssertNil(try refused.store.load(for: account))
    }

    func testEnabledSetupSignOutRemovesSessionAndCatalogue() async throws {
        let fixture = ProtonSetupFixture([.challenge, .storable, .plan, .logicals, .init(.end, status: 503, "")])
        let account = UUID()
        let flow = try XCTUnwrap(fixture.setup.signIn(for: account, stillCurrent: { true }))
        submitPassword(flow)
        try await waitFor { flow.state == .signed || !flow.isWorking }
        try await fixture.setup.disconnect(for: account)
        XCTAssertNil(try fixture.store.load(for: account))
        XCTAssertNil(fixture.setup.directory.catalogue(for: account))
        XCTAssertEqual(fixture.setup.status, .idle)
        let endpoints = await fixture.script.endpoints
        XCTAssertEqual(endpoints.last, .end)
    }

    func testRestoredSessionRefreshExpiryShowsEnded() async throws {
        // As Android: a refresh happens only after a 401, so the plan read is refused first.
        let fixture = ProtonSetupFixture([.init(.plan, status: 401, ""), .init(.refresh, status: 401, "")])
        let account = UUID()
        try fixture.store.save(.init(uid: "fixture-uid", access: "fixture-access", refresh: "fixture-refresh"), for: account)
        fixture.setup.start(for: account)
        try await waitFor { fixture.setup.status == .ended }
        XCTAssertNil(try fixture.store.load(for: account))
        XCTAssertNil(fixture.setup.directory.catalogue(for: account))
        let flow = try XCTUnwrap(fixture.setup.signIn(for: account, stillCurrent: { true }))
        XCTAssertEqual(flow.state, .ended)
    }

    /// A keychain that doesn't answer at launch (locked, say) is tried again: once it answers, Proton's list loads.
    func testSessionLockedAtLaunchLoadsOnceTheKeychainAnswers() async throws {
        let fixture = ProtonSetupFixture([.plan, .logicals, .plan, .logicals])
        let account = UUID()
        try fixture.store.save(.init(uid: "fixture-uid", access: "fixture-access", refresh: "fixture-refresh"), for: account)
        fixture.storage.locked.withLock { $0 = true }
        fixture.setup.start(for: account)
        XCTAssertEqual(fixture.setup.status, .unavailable)
        fixture.storage.locked.withLock { $0 = false }
        await fixture.setup.reload(for: account)
        try await waitFor { fixture.setup.status == .ready }
        XCTAssertNotNil(fixture.setup.directory.catalogue(for: account))
    }

    /// Locked at launch, then empty: never signed in to Proton's list, so nothing "ended".
    func testLockedLaunchWithoutASessionStaysSignedOut() async throws {
        let fixture = ProtonSetupFixture([])
        let account = UUID()
        fixture.storage.locked.withLock { $0 = true }
        fixture.setup.start(for: account)
        XCTAssertEqual(fixture.setup.status, .unavailable)
        fixture.storage.locked.withLock { $0 = false }
        await fixture.setup.reload(for: account)
        try await waitFor { fixture.setup.status == .idle }
        XCTAssertNotNil(fixture.setup.signIn(for: account, stillCurrent: { true }))
    }

    /// A slot that didn't answer for an account now gone doesn't block the next account's sign-in.
    func testAnotherAccountStartsSignedOutAfterAnUnansweredSlot() throws {
        let fixture = ProtonSetupFixture([])
        let gone = UUID()
        try fixture.store.save(.init(uid: "fixture-uid", access: "fixture-access", refresh: "fixture-refresh"), for: gone)
        fixture.storage.locked.withLock { $0 = true }
        fixture.setup.start(for: gone)
        fixture.storage.locked.withLock { $0 = false }
        fixture.storage.state.withLock { $0.data = nil }
        let next = UUID()
        fixture.setup.start(for: next)
        XCTAssertEqual(fixture.setup.status, .idle)
        XCTAssertNotNil(fixture.setup.signIn(for: next, stillCurrent: { true }))
    }

    func testDisabledSetupKeepsLegacyPickerAndDoesNotTouchSession() async throws {
        let fixture = ProtonSetupFixture([], enabled: false)
        let account = UUID()
        XCTAssertNil(fixture.setup.signIn(for: account, stillCurrent: { true }))
        XCTAssertNil(fixture.setup.sourceText(thirdParty: true))
        fixture.setup.start(for: account)
        try await fixture.setup.disconnect(for: account)
        XCTAssertEqual(fixture.storage.state.withLock { $0.calls }, 0)
        let endpoints = await fixture.script.endpoints
        XCTAssertTrue(endpoints.isEmpty)
        XCTAssertEqual(ProtonSetup.location(Location(provider: "proton"), source: nil), Location(provider: "proton"))
    }

    func testFirstPartySavedSourceSurvivesFormatEightLocation() throws {
        let account = UUID()
        let chosen = ProtonSetup.location(Location(provider: "proton", countryCode: "GB"), source: .firstParty, account: account)
        let encoded = try JSONEncoder().encode(chosen)
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: encoded) as? [String: Any])
        let legacy = try JSONSerialization.data(withJSONObject: [
            "version": 8, "defaultRoute": "main", "routes": [["id": "main", "loc": object]]
        ])
        let setup = try Setup.readWithLocalRules(legacy, trusted: false)
        let roundTrip = try XCTUnwrap(setup.route("main")?.loc)
        XCTAssertEqual(roundTrip.group, "protonDirect")
        XCTAssertNil(roundTrip.proto)
        XCTAssertEqual(ProtonSetup.savedSource(roundTrip), .firstParty)
        var unchosen = chosen
        unchosen.protonChoice = nil
        unchosen.group = nil
        let outside = ProtonSetup.location(unchosen, source: .thirdParty, account: account)
        XCTAssertEqual(outside.group, "protonCatalogue")
        XCTAssertNil(outside.proto)
        XCTAssertEqual(ProtonSetup.savedSource(outside), .thirdParty)
        var oldMarker = outside
        oldMarker.proto = "protonDirect"
        XCTAssertEqual(ProtonSetup.savedSource(oldMarker), .thirdParty)
    }

    func testConfiguredFavouriteLosesItsTagWhenSavedAsRoute() {
        let favourite = Location(provider: "proton", group: "protonConfigured")
        // A bare tag is no saved choice: only one bound to a signed-in account names its source.
        XCTAssertNil(ProtonSetup.savedSource(favourite))
        XCTAssertEqual(ProtonSetup.savedSource(ProtonSetup.location(Location(provider: "proton"), source: .configured, account: UUID())),
                       .configured)
        let route = ProtonSetup.location(favourite, source: .configured)
        XCTAssertNil(route.group)
        XCTAssertNil(route.proto)
    }
}

private extension ProtonSignInScript.Step {
    static let storable = Self(.signIn, #"{"Code":1000,"ServerProof":"Yw==","UID":"fixture-uid","AccessToken":"fixture-access","RefreshToken":"fixture-refresh","Scope":"vpn"}"#)
    static let storablePending = Self(.signIn, #"{"Code":1000,"ServerProof":"Yw==","UID":"fixture-uid","AccessToken":"fixture-access","RefreshToken":"fixture-refresh","TwoFactor":1}"#)
    static let plan = Self(.plan, #"{"Code":1000,"VPN":{"MaxTier":2}}"#)
    static let logicals = Self(.logicals, #"{"Code":1000,"LogicalServers":[{"Name":"UK#1","EntryCountry":"GB","ExitCountry":"GB","City":"London","Tier":0,"Features":0,"Status":1,"Servers":[{"Status":1,"Domain":"free.invalid","EntryIP":"192.0.2.1","X25519PublicKey":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}]}]}"#)
}

@MainActor
private struct ProtonSetupFixture {
    nonisolated final class Storage: Sendable {
        let state = Mutex((data: Optional<Data>.none, calls: 0))
        /// The keychain doesn't answer (`errSecInteractionNotAllowed`), as when it is locked.
        let locked = Mutex(false)
    }

    let storage: Storage
    let script: ProtonSignInScript
    let store: ProtonSession
    let setup: ProtonSetup

    init(_ steps: [ProtonSignInScript.Step], enabled: Bool = true) {
        let storage = Storage()
        self.storage = storage
        let script = ProtonSignInScript(steps)
        self.script = script
        store = ProtonSession(storage: .init(read: {
            if storage.locked.withLock({ $0 }) { throw ProtonSession.Failure.unavailable(errSecInteractionNotAllowed) }
            return storage.state.withLock { $0.calls += 1; return $0.data }
        }, write: { data in
            storage.state.withLock { $0.calls += 1; $0.data = data }
        }, remove: {
            storage.state.withLock { $0.calls += 1; $0.data = nil }
        }))
        setup = ProtonSetup(enabled: enabled, plan: Proton(), auth: ProtonAuth(transport: { try await script.send($0) },
            proof: { _, _ in .init(clientEphemeral: "YQ==", clientProof: "Yg==", expectedServerProof: "Yw==") }),
            store: store, directory: ProtonDirectory())
    }
}
