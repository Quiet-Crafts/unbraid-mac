import SystemConfiguration
import XCTest

final class MacNetworkTests: XCTestCase {
    func testOnlyAVpnThatCameOnDuringThePauseTookOver() {
        XCTAssertTrue(OtherVpn.tookOver(before: [], now: ["nord"]))
        XCTAssertTrue(OtherVpn.tookOver(before: ["work"], now: ["work", "nord"]))
        // One that ran next to unbraid, one gone since, or none: the pause ends as always.
        XCTAssertFalse(OtherVpn.tookOver(before: ["work"], now: ["work"]))
        XCTAssertFalse(OtherVpn.tookOver(before: ["work"], now: []))
        XCTAssertFalse(OtherVpn.tookOver(before: [], now: []))
        // Not known (the app was opened during the pause, or macOS didn't answer): as before.
        XCTAssertFalse(OtherVpn.tookOver(before: nil, now: ["nord"]))
        XCTAssertFalse(OtherVpn.tookOver(before: [], now: nil))
    }

    func testUnbraidsOwnProfileAndPlainNetworksAreNoOtherVpn() {
        XCTAssertTrue(OtherVpn.isOther(["Type": "VPN", "SubType": "com.example.vpn"], own: "app.unbraid"))
        XCTAssertFalse(OtherVpn.isOther(["Type": "VPN", "SubType": "app.unbraid"], own: "app.unbraid"))
        XCTAssertFalse(OtherVpn.isOther(["Type": "Ethernet"], own: "app.unbraid"))
        for on in [SCNetworkConnectionStatus.connected, .connecting] { XCTAssertTrue(OtherVpn.isOn(on)) }
        for off in [SCNetworkConnectionStatus.disconnected, .disconnecting] { XCTAssertFalse(OtherVpn.isOn(off)) }
        XCTAssertEqual(OtherVpn.on(["a": .connected, "b": .disconnected]), ["a"])
        XCTAssertEqual(OtherVpn.on([:]), [])
        XCTAssertNil(OtherVpn.on(["a": .connected, "b": .invalid]))
    }

    func testASignInPageCountsOnceWhenItCloses() {
        var pages = WifiSignIn.Pages()
        XCTAssertFalse(pages.finished(["en0": false]))
        XCTAssertFalse(pages.finished(["en0": true]))
        XCTAssertFalse(pages.finished(["en0": true, "en1": false]))
        XCTAssertTrue(pages.finished(["en0": false]))
        XCTAssertFalse(pages.finished(["en0": false]))
        // The Wi-Fi went away with its page open: joining the next one is a network change of its own.
        XCTAssertFalse(pages.finished(["en0": true]))
        XCTAssertFalse(pages.finished([:]))
        XCTAssertFalse(pages.finished(["en0": false]))
    }
}
