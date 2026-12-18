import Foundation
import XCTest

final class ProtonSourceTextTests: XCTestCase {
    func testPickerNamesEachSourceAndLimitsPlanToProtonsList() {
        XCTAssertEqual(ProtonSourceText(source: .firstParty, plan: .paid, enabledLists: [.firstParty]).title,
                       "Proton's server list · Plus plan")
        XCTAssertEqual(ProtonSourceText(source: .firstParty, plan: .free, enabledLists: [.firstParty]).title,
                       "Proton's server list · Free plan")
        XCTAssertEqual(ProtonSourceText(source: .configured, plan: .paid, enabledLists: []).title,
                       "Configured server")
        XCTAssertEqual(ProtonSourceText(source: .thirdParty, plan: .paid, enabledLists: [.thirdParty]).title,
                       "Gluetun's server list")
    }

    func testBrowseActionRequiresBothListsAndTargetsTheOtherList() {
        let both: Set<ProtonSourceIdentity.Source> = [.firstParty, .thirdParty]
        let direct = ProtonSourceText(source: .firstParty, plan: .paid, enabledLists: both)
        XCTAssertEqual(direct.browseAction?.title, "Browse Gluetun's List Instead")
        XCTAssertEqual(direct.browseAction?.source, .thirdParty)
        let gluetun = ProtonSourceText(source: .thirdParty, plan: .free, enabledLists: both)
        XCTAssertEqual(gluetun.browseAction?.title, "Browse Proton's List Instead")
        XCTAssertEqual(gluetun.browseAction?.source, .firstParty)

        XCTAssertNil(ProtonSourceText(source: .firstParty, plan: .paid, enabledLists: [.firstParty]).browseAction)
        XCTAssertNil(ProtonSourceText(source: .thirdParty, plan: .paid, enabledLists: [.thirdParty]).browseAction)
        XCTAssertNil(ProtonSourceText(source: .configured, plan: .paid, enabledLists: both).browseAction)
    }

    func testUntaggedMacRouteWarnsOnlyWhenTheGateRequiresReselection() {
        let olderRoute = Location(provider: "proton", city: "Milan")
        XCTAssertNil(ProtonSourceText.routeWarning(location: olderRoute, selection: nil, accountSource: .thirdParty,
                                                  current: nil, listing: nil))
        XCTAssertEqual(ProtonSourceText.routeWarning(location: olderRoute, selection: nil, accountSource: .firstParty,
                                                    current: nil, listing: nil),
                       "This route was made by an older version. Use Change Location… to pick its location again.")
    }

    func testExplicitRouteUsesFreshnessAndGetsNeutralReselectionCopy() throws {
        let route = Location(provider: "proton-free", group: "protonDirect")
        let scope = ProtonSourceIdentity.Scope(account: UUID(), plan: .free, source: .firstParty,
                                               sourceIncarnation: UUID())
        let selection = try XCTUnwrap(ProtonSourceIdentity.Selection(scope: scope, provenance: .explicit(.firstParty),
                                                                     group: UUID(), place: UUID()))
        let current = ProtonSourceIdentity.Freshness(scope: scope, session: UUID(), listRevision: UUID())
        let old = ProtonSourceIdentity.Freshness(scope: scope, session: current.session, listRevision: UUID())

        XCTAssertNil(ProtonSourceText.routeWarning(location: route, selection: selection, accountSource: .firstParty,
                                                  current: current, listing: .init(freshness: current, choices: [selection])))
        XCTAssertEqual(ProtonSourceText.routeWarning(location: route, selection: selection, accountSource: .firstParty,
                                                    current: current, listing: .init(freshness: old, choices: [selection])),
                       "Use Change Location… to pick this route's location again.")
    }

    func testOtherProvidersNeverShowAProtonWarning() {
        XCTAssertNil(ProtonSourceText.routeWarning(location: Location(provider: "nord"), selection: nil,
                                                  accountSource: nil, current: nil, listing: nil))
    }
}
