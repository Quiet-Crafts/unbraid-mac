import XCTest

final class NetbirdDiagnosticsTests: XCTestCase {
    // The host-less target does not compile the clipboard collector or the notification sender.
    private func source(_ path: String) throws -> String {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        return try String(contentsOf: root.appending(path: path), encoding: .utf8)
    }

    func testCopyDiagnosticsReportsNetBirdExitStatesWithoutValues() throws {
        let copy = try source("App/UI/DiagnosticsCopy.swift")
        XCTAssertTrue(copy.contains("switch NbPicker.warning(r, home: running.home, status: v.runState.netbird)"))
        XCTAssertTrue(copy.contains("case .signedOut, .refused: live.trouble[r.id] = .signedOut"))
        XCTAssertTrue(copy.contains("case .unreachable: live.trouble[r.id] = .offline(\"\")"))
        XCTAssertTrue(copy.contains("case .gone: live.trouble[r.id] = .gone(\"\")"))
        XCTAssertTrue(copy.contains("routeLive.blocked.subtract(explainedNetbird)"))
        XCTAssertTrue(copy.contains("routes: Diagnostics.routeLines(shown, routeLive)"))
    }

    func testNotifierRequestsOnlyAlertPermission() throws {
        let notifier = try source("App/Engine/Notifier.swift")
        let requests = notifier.split(separator: "\n").filter { $0.contains(".requestAuthorization(") }
        XCTAssertEqual(requests.count, 1)
        XCTAssertTrue(requests.first?.contains(".requestAuthorization(options: [.alert])") == true)
    }
}
