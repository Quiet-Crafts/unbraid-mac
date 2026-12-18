import SwiftUI
import XCTest

/// The Ping row of the device details sheet: when the row is drawn at all, and
/// what it says in each state the board drew. Every attempt below is made by D-5a's own model, so each state is
/// reached the way a real ping reaches it, and no clock or transport is faked.
final class TsPingTextTests: XCTestCase {
    private typealias Text = TsPingText
    private typealias Ping = TsPing

    private let t0 = ContinuousClock.now
    private let nas = Text.Target(name: "nas", ipv4: "100.64.0.3")

    private func reply(_ ms: Int = 23, _ path: Ping.Path? = nil) -> Ping.Reply { .answer(ms: ms, path: path) }

    /// An attempt at `address` with `replies` recorded, ended by `why` or `end` when given: made by `Ping.Model`, never
    /// by hand, so the attempt is the one the pinger would hold.
    private func attempt(_ replies: [Ping.Reply] = [], end: Ping.Ending? = nil, why: String? = nil,
                         address: String = "100.64.0.3") -> Ping.Attempt? {
        var model = Ping.Model()
        let token = model.start(peer: "nas", address: address, now: t0)
        for reply in replies { _ = model.note(reply, token: token) }
        if let why { _ = model.fail(why, token: token) }
        if let end { _ = model.end(end, token: token) }
        return model.attempt
    }

    private func row(_ target: Text.Target? = nil, attempt: Ping.Attempt?, available: Bool = true,
                     connected: Bool = true) -> Text.Row? {
        Text.row(target ?? nas, attempt: attempt, available: available, connected: connected)
    }

    // MARK: when the row is there at all

    func testNoRowWithoutAPingTransport() {
        XCTAssertNil(row(attempt: nil, available: false))
        // A reply behind it never draws the row on its own: the transport is what the button needs.
        XCTAssertNil(row(attempt: attempt([reply(23, .direct)]), available: false))
        XCTAssertNotNil(row(attempt: nil, available: true))
    }

    func testThisMacHasNoRow() {
        let local = Text.Target(name: "Local Mac", ipv4: "100.64.0.1", isThisMac: true)
        XCTAssertNil(row(local, attempt: nil))
        XCTAssertNil(row(local, attempt: attempt([reply(23, .direct)])))
    }

    func testADeviceWithoutIPv4HasNoRow() {
        XCTAssertNil(row(Text.Target(name: "nas", ipv4: nil), attempt: nil))
        XCTAssertNil(row(Text.Target(name: "nas", ipv4: "  "), attempt: nil))
        XCTAssertNotNil(row(Text.Target(name: "nas", ipv4: "100.64.0.3"), attempt: nil))
    }

    // MARK: at rest, and while unbraid is disconnected

    func testTheDeviceIsNamedInBothLabels() {
        let row = row(attempt: nil)
        XCTAssertEqual(row?.title, "Ping nas")
        XCTAssertEqual(row?.voiceOver, "Ping nas")
        XCTAssertEqual(row?.enabled, true)
        XCTAssertEqual(row?.replies, [])
        XCTAssertNil(row?.note)
    }

    func testADeviceTheTailnetHasNotNamedIsPingedByItsAddress() {
        XCTAssertEqual(row(Text.Target(name: " ", ipv4: "100.64.0.3"), attempt: nil)?.title, "Ping 100.64.0.3")
    }

    func testDisconnectedTheRowStaysAndSaysWhyItCannotPing() {
        let atRest = row(attempt: nil, connected: false)
        XCTAssertEqual(atRest?.enabled, false)
        XCTAssertEqual(atRest?.note, "Connect unbraid to ping this device")
        XCTAssertEqual(atRest?.title, "Ping nas")
        XCTAssertEqual(atRest?.voiceOver, "Ping nas")
        XCTAssertEqual(atRest?.replies, [])
        // A ping that was running when unbraid went away shows nothing of itself: the button is what the row is about
        // now, and the view stops that ping.
        let stopped = row(attempt: attempt([reply(23, .direct)]), connected: false)
        XCTAssertEqual(stopped?.enabled, false)
        XCTAssertEqual(stopped?.replies, [])
        XCTAssertEqual(stopped?.note, "Connect unbraid to ping this device")
    }

    // MARK: one ping through its states

    func testWaitingForReplyThreeOfFive() {
        let row = row(attempt: attempt([reply(23, .direct), reply(31, .region("ams"))]))
        XCTAssertEqual(row?.title, "Stop Ping")
        XCTAssertEqual(row?.voiceOver, "Stop pinging nas")
        XCTAssertEqual(row?.enabled, true)
        XCTAssertEqual(row?.replies, ["23 ms · direct", "31 ms · relay AMS"])
        XCTAssertEqual(row?.note, "Waiting for reply 3 of 5")
    }

    func testThreeRepliesThenTheDeadlineKeepsThemWithoutANoAnswerNote() {
        let attempt = attempt([reply(23, .direct), reply(28), reply(41, .peerRelay("mac-mini"))], end: .deadline)
        XCTAssertEqual(attempt?.ending, .deadline)
        let row = row(attempt: attempt)
        XCTAssertEqual(row?.replies, ["23 ms · direct", "28 ms", "41 ms · peer relay mac-mini"])
        XCTAssertNil(row?.note)
        XCTAssertEqual(row?.title, "Ping nas") // ready to try again
        XCTAssertEqual(row?.voiceOver, "Ping nas")
        XCTAssertEqual(row?.enabled, true)
    }

    func testDeadlineWithoutRepliesSaysNoAnswer() {
        let row = row(attempt: attempt(end: .deadline))
        XCTAssertEqual(row?.replies, [])
        XCTAssertEqual(row?.note, "No answer in 10 s. The device may be asleep or blocking pings.")
    }

    @MainActor func testUsedBridgeDeallocatesAfterStopping() throws {
        let engine = PingFixture()
        var bridge: PingBridge? = PingBridge(transport: engine, clock: engine)
        weak var freed = bridge
        bridge?.ping(peer: nas.label, address: try XCTUnwrap(nas.address))
        bridge?.stop()
        XCTAssertEqual(engine.closes, 1)
        bridge = nil
        XCTAssertNil(freed)
    }

    @MainActor func testHostedDetailsOpensRenameOnlyForThisMac() async throws {
        let view = HostedDetails()
        defer { view.close() }
        var name: String? = "synthetic-node"
        let owner = TsLogin.KeyEditorContext(server: nil, identity: 1, operation: 1)
        let setup = DeviceDetails.RenameSetup(readName: { name }, context: { owner }, confirmed: { true },
                                              write: { name = $0 })

        view.show(connected: true, rename: setup)
        _ = try await view.item("Ping nas")
        XCTAssertFalse(view.items.contains { $0.matches("Rename This Mac") })

        view.show(connected: true, thisMac: true, rename: setup)
        let rename = try await view.item("Rename This Mac")
        XCTAssertTrue(rename.press())
        let reset = try await view.item(DeviceNameText.reset)
        XCTAssertTrue(reset.press())
        XCTAssertNil(name)
    }

    @MainActor func testHostedIdleRowShowsTheReplyLimit() async throws {
        let view = HostedDetails()
        defer { view.close() }
        let ping = try await view.item("Ping nas")
        XCTAssertTrue(ping.enabled)
        _ = try await view.item("Up to 5 replies in 10 s")
    }

    @MainActor func testHostedDoneClosesPing() async throws {
        let view = HostedDetails()
        defer { view.close() }
        let ping = try await view.item("Ping nas")
        XCTAssertTrue(ping.press())
        _ = try await view.item("Stop pinging nas")
        let done = try await view.item("Done")
        XCTAssertTrue(done.press())
        _ = try await view.item("Ping nas")
        XCTAssertEqual(view.engine.closes, 1)
    }

    @MainActor func testHostedAppHideClosesPing() async throws {
        let view = HostedDetails()
        defer { view.close() }
        let ping = try await view.item("Ping nas")
        XCTAssertTrue(ping.press())
        _ = try await view.item("Stop pinging nas")
        NotificationCenter.default.post(name: NSApplication.willHideNotification, object: NSApp)
        _ = try await view.item("Ping nas")
        XCTAssertEqual(view.engine.closes, 1)
    }

    @MainActor func testHostedPingCanBeCancelledAndRepliesAreSeparateVoiceOverItems() async throws {
        let view = HostedDetails()
        defer { view.close() }
        let ping = try await view.item("Ping nas")
        XCTAssertEqual(ping.role, .button)
        XCTAssertTrue(ping.press())
        _ = try await view.item("Stop pinging nas")
        view.engine.reply?(reply(23, .direct))
        view.engine.reply?(reply(31, .region("ams")))
        let first = try await view.item("23 ms · direct")
        let second = try await view.item("31 ms · relay AMS")
        XCTAssertEqual(first.role, .staticText)
        XCTAssertEqual(second.role, .staticText)
        XCTAssertFalse(first.node === second.node)
        let stop = try await view.item("Stop pinging nas")
        view.engine.now += .seconds(NSEvent.doubleClickInterval)
        XCTAssertTrue(stop.press())
        _ = try await view.item("Ping nas")
        XCTAssertEqual(view.engine.closes, 1)
        _ = try await view.item("Ping stopped.")
        _ = try await view.item("23 ms · direct")
        _ = try await view.item("31 ms · relay AMS")
        let restart = try await view.item("Ping nas")
        XCTAssertTrue(restart.press())
        _ = try await view.item("Waiting for reply 1 of 5")
        XCTAssertFalse(view.items.contains { $0.matches("23 ms · direct") || $0.matches("31 ms · relay AMS") })
    }

    @MainActor func testHostedDisconnectClosesThePingAndReconnectDoesNotRestoreReplies() async throws {
        let view = HostedDetails()
        defer { view.close() }
        let ping = try await view.item("Ping nas")
        XCTAssertTrue(ping.press())
        _ = try await view.item("Stop pinging nas")
        view.engine.reply?(reply(23, .direct))
        _ = try await view.item("23 ms · direct")
        view.show(connected: false)
        _ = try await view.item("Connect unbraid to ping this device")
        XCTAssertEqual(view.engine.closes, 1)
        view.engine.reply?(reply(31, .region("ams")))
        view.show(connected: true)
        let reconnected = try await view.item("Ping nas")
        XCTAssertTrue(reconnected.enabled)
        XCTAssertFalse(view.items.contains { $0.matches("23 ms · direct") || $0.matches("31 ms · relay AMS") })
    }

    func testTheFifthReplyEndsTheRowWithoutANote() {
        let attempt = attempt((0..<5).map { reply(20 + $0, .direct) })
        XCTAssertEqual(attempt?.ending, .full)
        let row = row(attempt: attempt)
        XCTAssertEqual(row?.replies.count, 5) // one line each, so one VoiceOver item each
        XCTAssertNil(row?.note) // nothing waits and nothing went unanswered
        XCTAssertEqual(row?.title, "Ping nas")
    }

    func testEachReplyItsOwnLineAndItsOwnWording() {
        XCTAssertEqual(Text.say(reply(23, .direct)), "23 ms · direct")
        XCTAssertEqual(Text.say(reply(23, .peerRelay("mac-mini"))), "23 ms · peer relay mac-mini")
        XCTAssertEqual(Text.say(reply(23, .region("ams"))), "23 ms · relay AMS") // the DERP code upper-cased
        XCTAssertEqual(Text.say(reply(23)), "23 ms") // the engine named no path
        XCTAssertEqual(Text.say(.failed("i/o timeout")), "No reply: i/o timeout")
    }

    func testTheEnginesOwnErrorIsItsOwnWords() {
        let row = row(attempt: attempt(why: "Tailscale isn't connected on this Mac."))
        XCTAssertEqual(row?.replies, ["No reply: Tailscale isn't connected on this Mac."])
        XCTAssertNil(row?.note) // the error stands at once, not after the deadline
        XCTAssertEqual(row?.title, "Ping nas")
    }

    func testStoppingKeepsRepliesAndShowsAStoppedNote() {
        let stopped = row(attempt: attempt([reply(23, .direct)], end: .closed))
        XCTAssertEqual(stopped?.replies, ["23 ms · direct"])
        XCTAssertEqual(stopped?.note, "Ping stopped.")
        XCTAssertEqual(stopped?.title, "Ping nas")
        XCTAssertEqual(row(attempt: attempt(end: .closed))?.note, "Ping stopped.")
    }

    func testVPNStopAndReloadHideThePreviousResults() {
        for end in [Ping.Ending.vpnStopped, .reloaded] {
            let row = row(attempt: attempt([reply(23, .direct)], end: end))
            XCTAssertEqual(row?.replies, [], "\(end)")
            XCTAssertNil(row?.note, "\(end)")
            XCTAssertEqual(row?.title, "Ping nas", "\(end)")
            XCTAssertEqual(row?.enabled, true, "\(end)")
        }
    }

    func testAnAttemptAtAnotherAddressIsNotShownHere() {
        let row = row(attempt: attempt([reply(23, .direct)], address: "100.64.0.2"))
        XCTAssertEqual(row?.replies, [])
        XCTAssertEqual(row?.title, "Ping nas")
        XCTAssertNil(row?.note)
    }
}

@MainActor private final class PingFixture: TsPingTransport, TsPingClock {
    private final class Session: TsPingSession {
        let engine: PingFixture
        init(_ engine: PingFixture) { self.engine = engine }
        func close() { engine.closes += 1 }
    }

    private final class Tick: TsPingTick {
        func cancel() {}
    }

    var closes = 0
    var reply: (@MainActor (TsPing.Reply) -> Void)?
    var now = ContinuousClock.now

    func open(_ address: String, reply: @escaping @MainActor (TsPing.Reply) -> Void,
              end: @escaping @MainActor (TsPing.StreamEnd) -> Void) throws -> any TsPingSession {
        self.reply = reply
        return Session(self)
    }

    func after(_ delay: Duration, _ work: @escaping @MainActor () -> Void) -> any TsPingTick { Tick() }
    func soon(_ work: @escaping @MainActor () -> Void) { Task { @MainActor in work() } }
}

@MainActor private final class HostedDetails {
    // SwiftUI's nodes respond to AppKit's accessibility selectors without formally adopting its full protocol.
    struct Item {
        let node: AnyObject
        var role: NSAccessibility.Role? { node.accessibilityRole?() }
        var enabled: Bool { node.isAccessibilityEnabled?() ?? false }
        var label: String? { node.accessibilityLabel?() }
        var value: String? {
            let value: Any? = node.accessibilityValue?()
            return value as? String
        }

        func matches(_ text: String) -> Bool { label == text || value == text }
        func press() -> Bool { node.accessibilityPerformPress?() ?? false }
    }

    let engine = PingFixture()
    private let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 430, height: 360),
                                  styleMask: [.titled], backing: .buffered, defer: false)
    private let host = NSHostingView(rootView: AnyView(EmptyView()))

    init() {
        window.isReleasedWhenClosed = false
        show(connected: true)
        host.sizingOptions = []
        window.contentView = host
        window.makeKeyAndOrderFront(nil)
    }

    func close() { window.close() }

    func show(connected: Bool, thisMac: Bool = false, rename: DeviceDetails.RenameSetup? = nil) {
        let peer = EngineWire.Devices.Device(id: "peer", name: "nas", os: "", ipv4: "192.0.2.3",
                                            online: true, lastSeen: 0, exitOption: false)
        let devices = EngineWire.Devices(me: thisMac ? peer : nil, owners: thisMac ? [] : [.init(devices: [peer])])
        let session = TailnetDevices.Session(epoch: 1, devices: devices)
        host.rootView = AnyView(DeviceDetails(reference: .init(id: peer.id, group: thisMac ? nil : .other),
                                              epoch: session.epoch, current: { session },
                                              ping: thisMac ? nil : .init(transport: engine, clock: engine, connected: connected),
                                              rename: rename)
            .environment(\.accessibilityEnabled, true))
    }

    var items: [Item] {
        func descendants(_ node: AnyObject) -> [Item] {
            [Item(node: node)] + (node.accessibilityChildren?() ?? []).flatMap { descendants($0 as AnyObject) }
        }
        return descendants(host) + (window.attachedSheet?.contentView.map { descendants($0) } ?? [])
    }

    func item(_ title: String, file: StaticString = #filePath, line: UInt = #line) async throws -> Item {
        let deadline = ContinuousClock.now + .seconds(2)
        repeat {
            host.layoutSubtreeIfNeeded()
            if let item = items.first(where: { $0.matches(title) }) { return item }
            try await Task.sleep(for: .milliseconds(10))
        } while ContinuousClock.now < deadline
        let observed = items.compactMap { $0.label ?? $0.value }
        return try XCTUnwrap(nil as Item?, "Missing accessibility item: \(title). Saw \(observed).",
                             file: file, line: line)
    }
}
