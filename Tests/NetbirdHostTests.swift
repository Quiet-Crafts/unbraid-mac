import Foundation
import ObjectiveC
import XCTest

final class NetbirdHostTests: XCTestCase {
    func testManagementAddressAllowsOnlyHTTPSOrigin() {
        XCTAssertEqual(NetbirdRequest.server(" https://example.org:8443/ "), "https://example.org:8443")
        XCTAssertEqual(NetbirdRequest.server("HTTPS://[2001:db8::1]"), "https://[2001:db8::1]")
        for address in ["example.org", "http://example.org", "https:///", "https://example.org/path",
                        "https://example.org/%2F", "https://example.org//", "https://example.org?", "https://example.org#",
                        "https://user@example.org", "https://example.org:0", "https://example.org:65536",
                        "https://example.org:", "https://example.org\\other.example.org", "https://exa mple.org"] {
            XCTAssertNil(NetbirdRequest.server(address), address)
        }
    }

    func testPingRequiresOneNumericAddressAndBoundedTimeout() {
        XCTAssertTrue(NetbirdRequest.canPing("192.0.2.1", timeoutMs: 2_000))
        XCTAssertTrue(NetbirdRequest.canPing("2001:db8::1", timeoutMs: 1))
        for address in ["example.org", "192.0.2.1:80", "192.0.2.1 192.0.2.2", "192.0.2.0/24", "fe80::1%en0"] {
            XCTAssertFalse(NetbirdRequest.canPing(address, timeoutMs: 1), address)
        }
        for timeout: Int32 in [.min, 0, 2_001, .max] {
            XCTAssertFalse(NetbirdRequest.canPing("192.0.2.1", timeoutMs: timeout))
        }
    }

    func testNetworkChangeUsesCurrentListenerEvenOnSameInterface() {
        for pathAlreadyUpdated in [false, true] {
            XCTAssertTrue(NetbirdNetworkChange.shouldNotify(.path, hasListener: true, stopping: false,
                                                            pathUpdatedSinceSleep: pathAlreadyUpdated))
            XCTAssertEqual(NetbirdNetworkChange.shouldNotify(.wake, hasListener: true, stopping: false,
                                                             pathUpdatedSinceSleep: pathAlreadyUpdated), !pathAlreadyUpdated)
        }
        for event: NetbirdNetworkChange.Event in [.path, .wake] {
            XCTAssertFalse(NetbirdNetworkChange.shouldNotify(event, hasListener: false, stopping: false,
                                                             pathUpdatedSinceSleep: false))
            XCTAssertFalse(NetbirdNetworkChange.shouldNotify(event, hasListener: true, stopping: true,
                                                             pathUpdatedSinceSleep: false))
        }
    }

    func testNetbirdCommandsAndEventAreOptional() {
        let commands: [Selector] = [#selector(CommandXPCProtocol.netbirdStatus(reply:)),
                                   #selector(CommandXPCProtocol.netbirdPing(_:timeoutMs:reply:)),
                                   #selector(CommandXPCProtocol.startNetbirdSignIn(_:privateKey:hostname:reply:)),
                                   #selector(CommandXPCProtocol.cancelNetbirdSignIn(reply:)),
                                   #selector(CommandXPCProtocol.netbirdSignOut(_:privateKey:reply:))]
        for command in commands {
            XCTAssertNotNil(protocol_getMethodDescription(CommandXPCProtocol.self, command, false, true).name)
            XCTAssertNil(protocol_getMethodDescription(CommandXPCProtocol.self, command, true, true).name)
        }
        let event = #selector(EngineEventsProtocol.netbirdSignIn(_:))
        XCTAssertNotNil(protocol_getMethodDescription(EngineEventsProtocol.self, event, false, true).name)
        XCTAssertNil(protocol_getMethodDescription(EngineEventsProtocol.self, event, true, true).name)
        _ = CommandInterface.make()
        _ = NSXPCInterface(with: EngineEventsProtocol.self)
    }

    func testSignInEventsRoundTripAsData() throws {
        let events: [NetbirdSignInWire] = [.failed(.unreachable), .page(url: "https://example.org/join?step=1", code: "ABCD"),
                                          .page(url: "https://example.org/join", code: ""), .finished(true), .finished(false)]
        let oldFailure = Data(#"{"finished":{"_0":false}}"#.utf8)
        XCTAssertEqual(try JSONDecoder().decode(NetbirdSignInWire.self, from: oldFailure), .finished(false))
        let category = NetbirdSignInWire.Failure("reach the management server at https://example.org/private")
        XCTAssertEqual(category, .unreachable)
        let wire = try JSONEncoder().encode(NetbirdSignInWire.failed(category))
        XCTAssertFalse(String(decoding: wire, as: UTF8.self).contains("example.org"))
        for event in events {
            let data = try JSONEncoder().encode(event)
            XCTAssertEqual(try JSONDecoder().decode(NetbirdSignInWire.self, from: data), event)
        }
    }
}
