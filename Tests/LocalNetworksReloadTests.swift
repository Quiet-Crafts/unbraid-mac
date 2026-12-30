import XCTest

final class LocalNetworksReloadTests: XCTestCase {
    func testConnectionEventsReloadEvenWhenTheRowsLookTheSame() {
        let row = LocalNetworks.Row(range: "192.0.2.0/24", interface: "en7", kind: .wifi,
                                    here: true, recognisable: true, chosen: false)
        let prefix = "State:/Network/Interface/"
        for entity in ["Link", "IPv4", "AirPort"] {
            XCTAssertTrue(LocalNetworks.shouldReload(changedKeys: [prefix + "en7/" + entity], showing: [row]))
        }
        XCTAssertFalse(LocalNetworks.shouldReload(changedKeys: [prefix + "en8/IPv4", prefix + "en7/IPv6"], showing: [row]))
        XCTAssertFalse(LocalNetworks.shouldReload(changedKeys: [prefix + "utun7/Link"], showing: nil))
        XCTAssertTrue(LocalNetworks.shouldReload(changedKeys: [prefix + "en7/IPv4"], showing: nil))
        XCTAssertTrue(LocalNetworks.shouldReload(changedKeys: [], showing: [row]), "The store restarted")
    }

    func testReloadDropsTheDraftForAReusedRangeAndKeepsTheSavedAwayNetwork() {
        let range = "10.250.0.0/24", away = "10.251.0.0/24"
        let saved = [LocalNetworks.Chosen(range: away, mark: "saved", kind: .ethernet)]
        let old = LocalNetworks.rows(saved, [.init(interface: "en7", range: range, mark: "old")])
        let fresh = LocalNetworks.rows(saved, [.init(interface: "en7", range: range, mark: "new")])
        XCTAssertEqual(old, fresh, "The different router cannot be detected by comparing rows")
        XCTAssertTrue(fresh[0].recognisable)
        XCTAssertFalse(fresh[1].here)
        XCTAssertTrue(LocalNetworks.shouldReload(changedKeys: ["State:/Network/Interface/en7/AirPort"], showing: old))

        var draft = LocalNetworks.savedTicks(in: old, editing: true)
        draft[range] = .wifi
        XCTAssertEqual(draft, [away: .ethernet, range: .wifi])
        XCTAssertEqual(LocalNetworks.savedTicks(in: fresh, editing: true), [away: .ethernet])
        XCTAssertEqual(LocalNetworks.savedTicks(in: fresh, editing: false), [:])
    }
}
