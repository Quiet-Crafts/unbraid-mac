import XCTest

/// Small pieces of app state that the views and the quit sequence rely on.
final class UiStateTests: XCTestCase {
    func testSidebarUsesPageBlurOnlyForDarkSeeThroughGround() {
        for dark in [false, true] {
            for (preset, wash, solidity) in [("Standard", 1.0, 0.0), ("Frosted", 0.85, 0.0), ("Clear", 0.70, 0.0), ("Solid", 1.0, 1.0)] {
                let paint = SidebarPaint.layers(dark: dark, solidity: solidity, pageWash: wash)
                // Look up the flag so this regression test also builds on the base, before Layers carried a blur choice.
                let blur = Mirror(reflecting: paint).descendant("blur") as? Bool
                XCTAssertEqual(blur, dark && wash < 1, "\(preset), dark: \(dark)")
            }
        }
    }

    func testDarkSidebarWearsThePageColourAndLightKeepsItsGlass() {
        // Dark follows the page wash, light keeps its glass, and both respect the Sidebar setting.
        for (dark, solidity, pageWash, ground) in [
            (true, 0.0, 1.0, 1.0),
            (true, 0.0, 0.7, 0.7),
            (false, 0.0, 1.0, 0.0),
            (false, 1.0, 1.0, 0.0),
            (true, 0.5, 1.0, 1.0),
        ] {
            let paint = SidebarPaint.layers(dark: dark, solidity: solidity, pageWash: pageWash)
            XCTAssertEqual(paint.ground, ground)
            XCTAssertEqual(paint.surface, solidity)
        }
    }

    func testAccessibilityForcesOpaqueSidebarInBothSchemes() {
        for dark in [false, true] {
            let paint = SidebarPaint.layers(dark: dark, solidity: 0.5, pageWash: 0.7, allowsTransparency: false)
            XCTAssertEqual(paint, .init(ground: 1, surface: 0, blur: false))
        }
    }

    func testTailscaleStatesAreNamedOnce() {
        XCTAssertNil(TailscaleStatus(nil))
        XCTAssertEqual(TailscaleStatus("Running"), .connected)
        XCTAssertEqual(TailscaleStatus("NeedsLogin"), .signInNeeded)
        XCTAssertEqual(TailscaleStatus("NeedsMachineAuth"), .awaitingApproval)
        XCTAssertEqual(TailscaleStatus("Starting"), .starting)
        XCTAssertEqual(TailscaleStatus("NoState"), .starting)
        XCTAssertEqual(TailscaleStatus("Stopped"), .stopped)
        XCTAssertEqual(TailscaleStatus("InUseOtherUser"), .unknown)
    }

    func testBoundedWaitReturnsWhenTheWorkFinishes() async {
        let start = ContinuousClock.now
        let finished = await bounded(5) { try? await Task.sleep(for: .milliseconds(20)) }
        XCTAssertTrue(finished)
        XCTAssertLessThan(ContinuousClock.now - start, .seconds(2))
    }

    func testBoundedWaitGivesUpAtItsDeadline() async {
        let gate = AsyncStream<Void>.makeStream()
        let start = ContinuousClock.now
        // Work that never finishes on its own: held behind a gate opened only after the wait.
        let finished = await bounded(0.2) { for await _ in gate.stream { return } }
        XCTAssertFalse(finished)
        XCTAssertLessThan(ContinuousClock.now - start, .seconds(2))
        gate.continuation.yield()
        gate.continuation.finish()
    }
}
