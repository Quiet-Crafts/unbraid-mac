import Foundation
import XCTest

final class ProtonPickerTextTests: XCTestCase {
    func testEarlierFavouritesAppearOnGluetunOnlyWhileItIsEnabled() {
        let earlier = Location(provider: "proton", countryCode: "CH", country: "Switzerland")
        let marked = ProtonSetup.location(earlier, source: .thirdParty, account: UUID())
        let both: Set<ProtonSourceIdentity.Source> = [.firstParty, .thirdParty]
        let outside = ProtonSourceText(source: .thirdParty, plan: .paid, enabledLists: both)
        XCTAssertEqual(outside.favourites([earlier, marked]).locations, [earlier, marked])
        XCTAssertNil(outside.favourites([earlier]).hint)

        let direct = ProtonSourceText(source: .firstParty, plan: .paid, enabledLists: both)
        XCTAssertEqual(direct.favourites([earlier, marked]).locations, [])
        XCTAssertEqual(direct.favourites([earlier]).hint, "Your earlier favourites are on Gluetun's list.")
        XCTAssertNil(direct.favourites([marked]).hint)

        let fromProton = ProtonSetup.location(earlier, source: .firstParty, account: UUID())
        XCTAssertEqual(direct.favourites([earlier, fromProton]).locations, [fromProton])
        XCTAssertNil(direct.favourites([earlier, fromProton]).hint)

        let directOnly = ProtonSourceText(source: .firstParty, plan: .paid, enabledLists: [.firstParty])
        XCTAssertNil(directOnly.favourites([earlier]).hint)
        let outsideOff = ProtonSourceText(source: .thirdParty, plan: .paid, enabledLists: [.firstParty])
        XCTAssertEqual(outsideOff.favourites([earlier, marked]).locations, [])
    }

    func testEarlierPinCanBeSelectedOnlyOnGluetunWithoutAddingSourceEvidence() throws {
        let row = try XCTUnwrap(ProviderFixtures.catalog("protonvpn").first { $0.serverName == "DE#187" })
        let pin = Location(provider: "proton", country: row.place, pinned: try Catalog.server(row))
        let both: Set<ProtonSourceIdentity.Source> = [.firstParty, .thirdParty]
        let outside = ProtonSourceText(source: .thirdParty, plan: .paid, enabledLists: both)
        let direct = ProtonSourceText(source: .firstParty, plan: .paid, enabledLists: both)
        let picked = ProtonSetup.location(pin, source: outside.source, account: UUID())
        XCTAssertEqual(picked, pin)
        XCTAssertTrue(outside.canSelect(picked))
        XCTAssertFalse(direct.canSelect(picked))
        var invalid = picked
        invalid.pinned?.protonListRevision = UUID()
        XCTAssertFalse(outside.canSelect(invalid))
    }

    func testBareRouteBannerChangesWhenAListIsReady() {
        for provider in ["proton", "proton-free"] {
            let bare = Location(provider: provider)
            XCTAssertEqual(ProtonSourceText.routeWarning(location: bare, selection: nil, accountSource: .firstParty,
                                                        current: nil, listing: nil, listReady: false),
                           "Sign in to Proton to choose a location.")
            for source in [ProtonSourceIdentity.Source.firstParty, .thirdParty] {
                XCTAssertEqual(ProtonSourceText.routeWarning(location: bare, selection: nil, accountSource: source,
                                                            current: nil, listing: nil, listReady: true),
                               "Choose this route's location.")
            }
        }
    }

    func testSavedPlacesAndPinsAreNotBareRoutes() {
        let saved = [
            Location(provider: "proton", countryId: 1), Location(provider: "proton", countryCode: "CH"),
            Location(provider: "proton", country: "Switzerland"), Location(provider: "proton", cityId: 1),
            Location(provider: "proton", city: "Zurich"), Location(provider: "proton", region: "Zurich"),
            Location(provider: "proton", pinned: Server(name: "CH#1", host: "ch.example.com", ip: "", publicKey: "", load: 0))
        ]
        for location in saved {
            XCTAssertEqual(ProtonSourceText.routeWarning(location: location, selection: nil, accountSource: .firstParty,
                                                        current: nil, listing: nil, listReady: false),
                           "This route was made by an older version. Use Change Location… to pick its location again.")
        }
        XCTAssertNil(ProtonSourceText.bareRouteMessage(Location(provider: "proton", group: "protonDirect"), listReady: false))
        XCTAssertNil(ProtonSourceText.bareRouteMessage(Location(provider: "nord"), listReady: false))
    }

    func testBareRoutesAskForProtonSignInWithoutAPublishedList() async throws {
        let plans: [any ProtonPlan] = [ProviderFixtures.proton(), ProviderFixtures.protonFree()]
        for plan in plans {
            var account = KeyAccount(privateKey: ProviderFixtures.priv, address: ["10.2.0.2/32"],
                                     dns: [], port: 51820, mtu: 1420)
            account.protonCatalogue = false
            account.protonSessionID = UUID()
            let blob = String(decoding: try JSONEncoder().encode(account), as: UTF8.self)

            do {
                _ = try await plan.connect(Location(provider: plan.id), blob, sourceSelectionEnabled: true)
                XCTFail("A bare route must ask for a location before connecting.")
            } catch let error as Unsupported {
                XCTAssertEqual(error.errorDescription, "Sign in to Proton to choose a location.")
            }
        }
    }
}
