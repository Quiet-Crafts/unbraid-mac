import SwiftUI
import XCTest

final class ProtonThirdPartyListTextTests: XCTestCase {
    func testOnAndOffReadAndroidCaptions() {
        XCTAssertEqual(ProtonThirdPartyListText.titleText, "Gluetun's list (third party)")
        XCTAssertEqual(ProtonThirdPartyListText(useThirdParty: true).detail,
                       "From Gluetun · turning this off may block routes that use it")
        XCTAssertEqual(ProtonThirdPartyListText(useThirdParty: false).detail,
                       "Pick Proton servers with one WireGuard key")
    }

    func testTrustTextSaysWhatTurningItOnTrusts() {
        // Android SignInScreen.kt:131. Layout B keeps it on screen, so it never depends on the value.
        let trust = "unbraid will trust Gluetun for Proton server addresses and public keys. "
            + "A wrong entry could send your traffic through a VPN server that Proton doesn't operate."
        XCTAssertEqual(ProtonThirdPartyListText.trustText, trust)
        XCTAssertEqual(ProtonThirdPartyListText(useThirdParty: true).trust, trust)
        XCTAssertEqual(ProtonThirdPartyListText(useThirdParty: false).trust, trust)
    }

    func testSwitchOffShowsTheExistingReadOnlyRowWithoutLookingForControls() throws {
        func available() -> Bool {
            XCTFail("With Proton's lists off the screen must not look up the Proton controls.")
            return true
        }
        let row = try XCTUnwrap(ProtonThirdPartyListText.readOnlyRow(protonAvailable: available(), published: nil,
                                                                     productionEnabled: false))
        XCTAssertEqual(row.title, "Server list")
        XCTAssertEqual(row.caption, "From gluetun's public list")
        let dated = try XCTUnwrap(ProtonThirdPartyListText.readOnlyRow(protonAvailable: available(),
                                                                       published: "6 Aug 2026", productionEnabled: false))
        XCTAssertEqual(dated.caption, "From gluetun's public list, published 6 Aug 2026")
    }

    func testPreviewReplacesTheReadOnlyRowOnlyForProton() {
        XCTAssertNil(ProtonThirdPartyListText.readOnlyRow(protonAvailable: true, published: nil, productionEnabled: true))
        XCTAssertEqual(ProtonThirdPartyListText.readOnlyRow(protonAvailable: false, published: nil,
                                                            productionEnabled: true)?.caption,
                       "From gluetun's public list")
    }

    func testNoConfirmationWhenEnablingOrWhenNoRouteDependsOnGluetun() {
        XCTAssertNil(ProtonThirdPartyListText.confirmationMessage(turningOn: true, impact: impact()))
        XCTAssertNil(ProtonThirdPartyListText.confirmationMessage(turningOn: false, impact: impact(includesEntry: false)))
    }

    func testTurnOffNamesOneRouteAndKeepsItsAppsAssigned() {
        XCTAssertEqual(ProtonThirdPartyListText.turnOffTitle, "Turn off Gluetun's server list?")
        XCTAssertEqual(ProtonThirdPartyListText.turnOffButton, "Turn Off")
        XCTAssertEqual(ProtonThirdPartyListText.cancelButton, "Cancel")
        XCTAssertEqual(ProtonThirdPartyListText.confirmationMessage(turningOn: false, impact: impact()),
                       "Netherlands will stop working. Your apps will stay assigned to this route.")
    }

    func testTurnOffNamesTheEntryAndItsViaUser() {
        XCTAssertEqual(ProtonThirdPartyListText.confirmationMessage(turningOn: false, impact: impact(includesVia: true)),
                       "Netherlands and Work Laptop (via Netherlands) will stop working. "
                       + "Your apps will stay assigned to their routes.")
    }

    private func impact(includesEntry: Bool = true, includesVia: Bool = false) -> ProtonCatalogueImpact {
        // Android ProtonLegacyTest.recoveryBlocksRevokedProtonAndItsViaExit, with the layout B route names.
        let account = UUID(uuid: (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1))
        let place = Location(provider: "proton", countryCode: "NL", country: "Netherlands")
        let entry = Route(id: "entry", loc: ProtonSetup.location(place, source: .thirdParty, account: account))
        let via = Route(id: "via", loc: Location(provider: "nord", country: "Work Laptop"), via: entry.id)
        let configured = Route(id: "configured", loc: ProtonSetup.location(Location(provider: "proton"),
                                                                            source: .configured, account: account))
        let other = Route(id: "other", loc: Location(provider: "nord"), via: configured.id)
        var routes = [configured, other]
        if includesEntry { routes.insert(entry, at: 0) }
        if includesVia { routes.append(via) }
        let setup = Setup(routes: routes, defaultRoute: includesVia ? via.id : configured.id, apps: ["app.other": other.id])
        return ProtonCatalogueImpact(saved: setup, running: nil, provider: "proton", account: account, hasProtonList: false)
    }

    @MainActor
    func testSectionRendersLabelHintAndTrustAndWritesItsBinding() async throws {
        var useThirdParty = false
        let changed = XCTestExpectation(description: "The switch writes to its binding")
        let section = ProtonThirdPartyListSection(useThirdParty: Binding(get: { useThirdParty }, set: { value in
            useThirdParty = value
            changed.fulfill()
        }))
        let (host, window) = hosted(section)
        defer { window.close() }

        let captions = spoken(in: host)
        XCTAssertTrue(captions.contains("Server list"), "\(captions)")
        XCTAssertTrue(captions.contains(ProtonThirdPartyListText.trustText),
                      "The trust text should always be on screen. \(captions)")
        let toggle = try XCTUnwrap(toggle(in: host), "The switch should expose its VoiceOver label.")
        XCTAssertEqual(attribute("accessibilityHelp", of: toggle) as? String,
                       "Pick Proton servers with one WireGuard key")
        XCTAssertEqual(attribute("accessibilityValue", of: toggle) as? NSNumber, 0)
        XCTAssertTrue(try press(toggle))
        await fulfillment(of: [changed], timeout: 1)
        XCTAssertTrue(useThirdParty)
    }

    @MainActor
    func testTurningItOnShowsTheOnCaptionWithoutAnAlert() async throws {
        // Layout B has no confirmation step: the row reads "on" as soon as the switch moves.
        let (host, window) = hosted(SwitchHost(useThirdParty: false))
        defer { window.close() }
        let before = try XCTUnwrap(toggle(in: host))
        XCTAssertEqual(attribute("accessibilityHelp", of: before) as? String,
                       "Pick Proton servers with one WireGuard key")
        XCTAssertTrue(try press(before))
        try await Task.sleep(for: .milliseconds(50))
        host.layoutSubtreeIfNeeded()

        let after = try XCTUnwrap(toggle(in: host))
        XCTAssertEqual(attribute("accessibilityHelp", of: after) as? String,
                       "From Gluetun · turning this off may block routes that use it")
        XCTAssertEqual(attribute("accessibilityValue", of: after) as? NSNumber, 1)
        XCTAssertFalse(spoken(in: host).contains("Pick Proton servers with one WireGuard key"),
                       "\(spoken(in: host))")
        XCTAssertTrue(spoken(in: host).contains(ProtonThirdPartyListText.trustText),
                      "The trust text stays on screen once it is on. \(spoken(in: host))")
    }

    @MainActor
    func testSectionKeepsTheValueItIsGivenRatherThanADefault() throws {
        // The caller injects the value, and with it the default: nothing here decides off (Android's default).
        let (host, window) = hosted(ProtonThirdPartyListSection(useThirdParty: .constant(true)))
        defer { window.close() }
        let toggle = try XCTUnwrap(toggle(in: host))
        XCTAssertEqual(attribute("accessibilityHelp", of: toggle) as? String,
                       "From Gluetun · turning this off may block routes that use it")
        XCTAssertEqual(attribute("accessibilityValue", of: toggle) as? NSNumber, 1)
        XCTAssertFalse(spoken(in: host).contains("Pick Proton servers with one WireGuard key"), "\(spoken(in: host))")
        XCTAssertTrue(spoken(in: host).contains(ProtonThirdPartyListText.trustText),
                      "The trust text should stay on screen. \(spoken(in: host))")
    }

    /// A host whose value SwiftUI observes, so a press re-renders the row as it would for a real caller.
    @MainActor
    private struct SwitchHost: View {
        @State var useThirdParty: Bool
        var body: some View { VStack { ProtonThirdPartyListSection(useThirdParty: $useThirdParty) } }
    }

    @MainActor
    private func hosted<V: View>(_ view: V) -> (NSHostingView<AnyView>, NSWindow) {
        let host = NSHostingView(rootView: AnyView(VStack { view }.environment(\.accessibilityEnabled, true)))
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 440, height: 240),
                              styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = host
        host.layoutSubtreeIfNeeded()
        return (host, window)
    }

    @MainActor
    private func toggle(in host: NSView) -> NSObject? {
        accessibleDescendants(of: host).first {
            attribute("accessibilityLabel", of: $0) as? String == "Gluetun's list (third party)"
        }
    }

    @MainActor
    private func spoken(in host: NSView) -> [String] {
        accessibleDescendants(of: host).flatMap { element in
            ["accessibilityLabel", "accessibilityValue", "accessibilityHelp"]
                .compactMap { attribute($0, of: element) as? String }
        }
    }

    // SwiftUI's nodes implement AppKit's accessibility selectors without adopting NSAccessibilityProtocol.
    @MainActor
    private func accessibleDescendants(of element: NSObject) -> [NSObject] {
        let children = attribute("accessibilityChildren", of: element) as? [NSObject] ?? []
        return children + children.flatMap { accessibleDescendants(of: $0) }
    }

    @MainActor
    private func attribute(_ name: String, of element: NSObject) -> Any? {
        let selector = NSSelectorFromString(name)
        guard element.responds(to: selector) else { return nil }
        return element.perform(selector)?.takeUnretainedValue()
    }

    @MainActor
    private func press(_ element: NSObject) throws -> Bool {
        let selector = NSSelectorFromString("accessibilityPerformPress")
        let implementation = try XCTUnwrap(element.responds(to: selector) ? element.method(for: selector) : nil)
        // Unlike the object-valued attributes, this AppKit selector returns a BOOL.
        typealias Press = @convention(c) (NSObject, Selector) -> ObjCBool
        return unsafeBitCast(implementation, to: Press.self)(element, selector).boolValue
    }
}
