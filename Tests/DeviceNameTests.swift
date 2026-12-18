import SwiftUI
import XCTest

/// The words and states of the dormant device-name sheet, without a view.
final class DeviceNameTextTests: XCTestCase {
    func testPrefilledNameIsTheEffectiveSavedName() {
        XCTAssertEqual(DeviceNameText.effective(nil), "unbraid")
        XCTAssertEqual(DeviceNameText.effective("unbraid"), "unbraid")
        XCTAssertEqual(DeviceNameText.effective(" node-7 "), "node-7")
        // A saved value the guard would refuse is the default name, as the compiler already treats it.
        XCTAssertEqual(DeviceNameText.effective("bad name"), "unbraid")

        let text = DeviceNameText(saved: "node-7", typed: "node-7")
        XCTAssertEqual(text.current, "node-7")

        // Android SettingsScreen.kt:1001-1010 again, with this Mac's words.
        XCTAssertEqual(DeviceNameText.title, "This Mac's name")
        XCTAssertEqual(DeviceNameText.subtitle, "The name this Mac asks your tailnet for")
        XCTAssertEqual(DeviceNameText.label, "Name")
        XCTAssertEqual(DeviceNameText.placeholder, "e.g. my-mac")
        XCTAssertEqual(DeviceNameText.save, "Save")
        XCTAssertEqual(DeviceNameText.cancel, "Cancel")
        XCTAssertEqual(DeviceNameText.reset, "Reset to unbraid")
    }

    func testSaveIsOfferedOnlyForAValidChangedNameInAnOpenedEditor() {
        XCTAssertFalse(DeviceNameText(saved: nil, typed: "unbraid", opened: true).canSave)
        XCTAssertFalse(DeviceNameText(saved: nil, typed: "  unbraid\n", opened: true).canSave)
        XCTAssertFalse(DeviceNameText(saved: "unbraid", typed: "unbraid", opened: true).canSave)

        let changed = DeviceNameText(saved: nil, typed: "node-7", opened: true)
        XCTAssertTrue(changed.canSave)
        XCTAssertEqual(changed.target, "node-7")
        XCTAssertEqual(DeviceNameText(saved: "unbraid", typed: " node-7\n", opened: true).target, "node-7")
        XCTAssertTrue(DeviceNameText(saved: "node-7", typed: "unbraid", opened: true).canSave)

        // Before the guard accepted the open at this context, neither action is offered.
        let unopened = DeviceNameText(saved: nil, typed: "node-7")
        XCTAssertFalse(unopened.canSave)
        XCTAssertFalse(unopened.canReset)
        XCTAssertTrue(unopened.canCancel)
    }

    func testInvalidNamesAreRefusedRatherThanShortened() {
        let longest = String(repeating: "a", count: 63)
        XCTAssertEqual(DeviceNameText(saved: nil, typed: longest, opened: true).target, longest)
        for invalid in ["", " ", "-start", "end-", "two words", "name\ninside", "name.example",
                        "underscored_name", "nœud", longest + "a"] {
            let text = DeviceNameText(saved: nil, typed: invalid, opened: true)
            XCTAssertNil(text.target, invalid)
            XCTAssertFalse(text.canSave, invalid)
        }
        // An over-long paste is said to be wrong, never quietly cut to 63.
        XCTAssertEqual(DeviceNameText(saved: nil, typed: longest + "a", opened: true).fieldError,
                       "Letters, digits and hyphens, up to 63")
        XCTAssertEqual(DeviceNameText.invalid, "Letters, digits and hyphens, up to 63")
    }

    func testFieldLineSaysWhatIsWrongOrWhyNothingWouldChange() {
        let ready = DeviceNameText(saved: nil, typed: "node-7", opened: true)
        XCTAssertNil(ready.fieldError)
        XCTAssertEqual(ready.fieldHint, DeviceNameText.note)
        XCTAssertEqual(DeviceNameText.note, "If an admin renamed this Mac in Tailscale, that name stays.")

        XCTAssertEqual(DeviceNameText(saved: nil, typed: "-node", opened: true).fieldError, DeviceNameText.invalid)
        // Nothing typed yet: the hint, not an error (Android SettingsScreen.kt:1008-1009).
        XCTAssertNil(DeviceNameText(saved: nil, typed: "", opened: true).fieldError)
        XCTAssertNil(DeviceNameText(saved: nil, typed: "   ", opened: true).fieldError)

        XCTAssertEqual(DeviceNameText(saved: nil, typed: "unbraid", opened: true).fieldHint, DeviceNameText.unchanged)
        XCTAssertEqual(DeviceNameText.unchanged, "This is the name this Mac uses already.")
    }

    func testResetIsOfferedOnlyWhileANameIsSetAndTheEditorIsOpen() {
        XCTAssertTrue(DeviceNameText(saved: "node-7", typed: "node-7", opened: true).canReset)
        XCTAssertTrue(DeviceNameText(saved: "node-7", typed: "node-8", opened: true).canReset)
        XCTAssertFalse(DeviceNameText(saved: nil, typed: "unbraid", opened: true).canReset)
        XCTAssertFalse(DeviceNameText(saved: "unbraid", typed: "unbraid", opened: true).canReset)
        XCTAssertFalse(DeviceNameText(saved: "node-7", typed: "node-7").canReset)
    }

    func testRefusalTellsSignOutFromAnotherServerAndFromAnEditThatIsOutOfDate() {
        let owner = TsLogin.KeyEditorContext(server: "https://control.example.invalid", identity: 1, operation: 2)
        XCTAssertNil(DeviceNameText.refusal(live: owner, openedIn: owner))
        XCTAssertEqual(DeviceNameText.refusal(live: nil, openedIn: owner), DeviceNameText.Refusal.signedOut)
        // The identity was erased, so this Mac is signed out of that tailnet.
        XCTAssertEqual(DeviceNameText.refusal(live: .init(server: owner.server, identity: 2, operation: 2),
                                             openedIn: owner), DeviceNameText.Refusal.signedOut)
        XCTAssertEqual(DeviceNameText.refusal(live: .init(server: "https://other.example.invalid", identity: 1, operation: 2),
                                             openedIn: owner), DeviceNameText.Refusal.serverChanged)
        // A new sign-in attempt at the same server: the edit is out of date, not signed out.
        XCTAssertEqual(DeviceNameText.refusal(live: .init(server: owner.server, identity: 1, operation: 3),
                                             openedIn: owner), DeviceNameText.Refusal.closed)
        // The same server written differently is the same server (TsLogin.sameServer).
        XCTAssertNil(DeviceNameText.refusal(live: .init(server: "HTTPS://CONTROL.example.invalid/", identity: 1, operation: 2),
                                            openedIn: owner))
    }

    func testARefusedFenceWithAnUnchangedContextSaysTheEditIsOutOfDate() {
        let owner = TsLogin.KeyEditorContext(server: "https://control.example.invalid", identity: 1, operation: 2)
        // The guard refused although the context still matches: it was spent, invalidated, or the caller was not
        // confirmed. Nothing here can be retried, so the sheet says the edit is out of date and stops offering Save.
        XCTAssertEqual(DeviceNameText.refused(live: owner, openedIn: owner), DeviceNameText.Refusal.closed)
        // A context that really changed keeps its own words.
        XCTAssertEqual(DeviceNameText.refused(live: nil, openedIn: owner), DeviceNameText.Refusal.signedOut)
        XCTAssertEqual(DeviceNameText.refused(live: .init(server: "https://other.example.invalid", identity: 1, operation: 2),
                                              openedIn: owner), DeviceNameText.Refusal.serverChanged)
        XCTAssertEqual(DeviceNameText.refused(live: .init(server: owner.server, identity: 1, operation: 3),
                                              openedIn: owner), DeviceNameText.Refusal.closed)

        let text = DeviceNameText(saved: "node-7", typed: "node-8", opened: true,
                                  refusal: DeviceNameText.refused(live: owner, openedIn: owner))
        XCTAssertEqual(text.saveError, DeviceNameText.message(.closed))
        XCTAssertFalse(text.canSave)
        XCTAssertFalse(text.canReset)
    }

    func testUppercaseIsTheNameTailscaleWouldKeep() {
        // Tailscale lowercases device names, so a saved one is kept in lower case.
        XCTAssertEqual(DeviceNameText.effective("Node-7"), "node-7")
        XCTAssertEqual(DeviceNameText.effective("NODE-7"), "node-7")

        // A typed name is saved in lower case, and that is the name the save is compared against.
        let typedUppercase = DeviceNameText(saved: nil, typed: "Node-7", opened: true)
        XCTAssertEqual(typedUppercase.target, "node-7")
        XCTAssertTrue(typedUppercase.canSave)

        // A case-only difference is the name this Mac uses already, not a change.
        let caseOnly = DeviceNameText(saved: "node-7", typed: "Node-7", opened: true)
        XCTAssertEqual(caseOnly.target, caseOnly.current)
        XCTAssertFalse(caseOnly.canSave)
        XCTAssertEqual(caseOnly.fieldHint, DeviceNameText.unchanged)
        XCTAssertFalse(DeviceNameText(saved: "NODE-7", typed: "node-7", opened: true).canSave)
    }

    func testEveryRefusalSaysTheNameWasNotSavedAndTurnsBothActionsOff() {
        let lines = [DeviceNameText.Refusal.signedOut, .serverChanged, .closed].map(DeviceNameText.message)
        XCTAssertEqual(Set(lines).count, 3)
        for line in lines {
            XCTAssertTrue(line.contains("wasn't saved"), line)
            XCTAssertTrue(line.contains("Open this again"), line)
        }
        XCTAssertEqual(lines[0], "Tailscale was signed out, so the name wasn't saved. Open this again to choose one.")
        XCTAssertEqual(lines[1], "This Mac uses a different Tailscale server now, so the name wasn't saved. Open this again to choose one.")
        XCTAssertEqual(lines[2], "This edit is out of date, so the name wasn't saved. Open this again to choose one.")

        let refused = DeviceNameText(saved: "node-7", typed: "node-8", opened: true, refusal: DeviceNameText.Refusal.serverChanged)
        XCTAssertEqual(refused.saveError, lines[1])
        XCTAssertFalse(refused.canSave)
        XCTAssertFalse(refused.canReset)
        XCTAssertTrue(refused.canCancel)
        XCTAssertNil(DeviceNameText(saved: "node-7", typed: "node-8", opened: true).saveError)
    }
}

/// The sheet itself, hosted: the field, the two actions, and the guard behind them.
@MainActor
final class DeviceNameSheetTests: XCTestCase {
    private let owner = TsLogin.KeyEditorContext(server: "https://control.example.invalid", identity: 1, operation: 2)

    func testHostedSheetPrefillsTheSavedName() {
        let editor = TsLogin.DeviceNameEditor()
        let token = editor.offer(for: owner)
        hosted(sheet(editor: editor, token: token, saved: "node-7")) { tree in
            tree.has("This Mac's name", "The name this Mac asks your tailnet for", "Name", "node-7")
            tree.enabled("Save", false)
            tree.enabled("Reset to unbraid", true)
            tree.enabled("Cancel", true)
        }
    }

    func testHostedDefaultNameHasNeitherSaveNorReset() {
        let editor = TsLogin.DeviceNameEditor()
        let token = editor.offer(for: owner)
        hosted(sheet(editor: editor, token: token, saved: nil)) { tree in
            tree.has("Name", "unbraid", "This is the name this Mac uses already.")
            tree.enabled("Save", false)
            tree.lacks(DeviceNameText.reset)
        }
    }

    func testHostedSheetSavesAChangedNameThroughTheGuard() throws {
        let editor = TsLogin.DeviceNameEditor()
        let token = editor.offer(for: owner)
        var writes: [String?] = []
        var closed = false
        try hosted(sheet(editor: editor, token: token, saved: "node-7", draft: "node-7-2",
                         write: { writes.append($0) }, close: { closed = true })) { tree in
            tree.enabled("Save", true)
            try tree.press("Save")
        }
        XCTAssertEqual(writes.count, 1)
        XCTAssertEqual(writes.first ?? nil, "node-7-2")
        XCTAssertTrue(closed, "Save closes the sheet once the guard let the write through")
    }

    func testHostedSheetResetsToTheDefaultName() throws {
        let editor = TsLogin.DeviceNameEditor()
        let token = editor.offer(for: owner)
        var writes: [String?] = []
        var closed = false
        try hosted(sheet(editor: editor, token: token, saved: "node-7",
                         write: { writes.append($0) }, close: { closed = true })) { tree in
            try tree.press("Reset to unbraid")
        }
        XCTAssertEqual(writes.count, 1)
        XCTAssertNil(writes.first ?? nil, "the default name is stored as no name at all")
        XCTAssertTrue(closed)
    }

    func testHostedSheetSaysWhyItCouldNotSaveAfterSignOut() {
        let editor = TsLogin.DeviceNameEditor()
        let token = editor.offer(for: owner)
        var writes: [String?] = []
        var closed = false
        hosted(sheet(editor: editor, token: token, saved: "node-7", draft: "node-7-2", live: { nil },
                     write: { writes.append($0) }, close: { closed = true })) { tree in
            tree.has("Tailscale was signed out, so the name wasn't saved. Open this again to choose one.")
            tree.enabled("Save", false)
        }
        XCTAssertEqual(writes.count, 0)
        XCTAssertFalse(closed)
    }

    func testHostedSheetRefusesAStaleServerAtSave() throws {
        let editor = TsLogin.DeviceNameEditor()
        let token = editor.offer(for: owner)
        var live: TsLogin.KeyEditorContext? = owner
        var writes: [String?] = []
        var closed = false
        try hosted(sheet(editor: editor, token: token, saved: "node-7", draft: "node-7-2", live: { live },
                         write: { writes.append($0) }, close: { closed = true })) { tree in
            tree.enabled("Save", true)
            live = TsLogin.KeyEditorContext(server: "https://other.example.invalid", identity: 1, operation: 2)
            try tree.press("Save")
            tree.has("This Mac uses a different Tailscale server now, so the name wasn't saved. Open this again to choose one.")
            tree.enabled("Save", false)
        }
        XCTAssertEqual(writes.count, 0)
        XCTAssertFalse(closed)
    }

    func testHostedSheetExplainsDeclinedConfirmation() throws {
        let editor = TsLogin.DeviceNameEditor()
        let token = editor.offer(for: owner)
        var writes: [String?] = []
        var closed = false
        try hosted(sheet(editor: editor, token: token, saved: "node-7", draft: "node-7-2", confirmed: { false },
                         write: { writes.append($0) }, close: { closed = true })) { tree in
            tree.enabled("Save", true)
            try tree.press("Save")
            tree.has("Couldn't confirm that the VPN extension can save this name safely. The name wasn't saved.")
            tree.lacks(DeviceNameText.message(DeviceNameText.Refusal.closed))
            tree.enabled("Save", false)
        }
        XCTAssertEqual(writes.count, 0, "an unconfirmed save writes nothing")
        XCTAssertFalse(closed, "the sheet stays open so the line can be read")
    }

    func testHostedSheetReadsNameWhenItOpens() {
        let editor = TsLogin.DeviceNameEditor()
        let token = editor.offer(for: owner)
        var saved = "node-7"
        let view = sheet(editor: editor, token: token, saved: "node-7", readName: { saved })
        saved = "node-8"
        hosted(view) { tree in
            tree.has("node-8")
            tree.enabled("Save", false)
        }
    }

    func testHostedSheetRefusesANameChangedBeforeSave() throws {
        let editor = TsLogin.DeviceNameEditor()
        let token = editor.offer(for: owner)
        var saved = "node-7"
        try hosted(sheet(editor: editor, token: token, saved: saved, draft: "node-9", readName: { saved },
                         confirmed: { XCTFail("A stale edit must stop before confirmation"); return true },
                         write: { _ in XCTFail("Overwrote a newer name") })) { tree in
            saved = "node-8"
            try tree.press("Save")
            tree.has(DeviceNameText.message(DeviceNameText.Refusal.closed))
        }
    }

    func testHostedSheetRechecksNameAfterConfirmation() throws {
        let editor = TsLogin.DeviceNameEditor()
        let token = editor.offer(for: owner)
        var saved = "node-7"
        try hosted(sheet(editor: editor, token: token, saved: saved, draft: "node-9", readName: { saved },
                         confirmed: { saved = "node-8"; return true },
                         write: { _ in XCTFail("Overwrote a name changed during confirmation") })) { tree in
            try tree.press("Save")
            tree.has(DeviceNameText.message(DeviceNameText.Refusal.closed))
            XCTAssertEqual(saved, "node-8")
        }
    }

    func testHostedSheetSaysTheEditIsOutOfDateWhenTheGuardWasInvalidated() throws {
        let editor = TsLogin.DeviceNameEditor()
        let token = editor.offer(for: owner)
        var writes: [String?] = []
        var closed = false
        try hosted(sheet(editor: editor, token: token, saved: "node-7", draft: "node-7-2",
                         write: { writes.append($0) }, close: { closed = true })) { tree in
            tree.enabled("Save", true)
            // A new identity operation started elsewhere, so the guard dropped this edit.
            editor.invalidate()
            try tree.press("Save")
            tree.has(DeviceNameText.message(DeviceNameText.Refusal.closed))
            tree.enabled("Save", false)
        }
        XCTAssertEqual(writes.count, 0, "a spent guard writes nothing")
        XCTAssertFalse(closed)
    }

    func testHostedSheetSavesTheLowercaseNameTailscaleKeeps() throws {
        let editor = TsLogin.DeviceNameEditor()
        let token = editor.offer(for: owner)
        var writes: [String?] = []
        var closed = false
        try hosted(sheet(editor: editor, token: token, saved: "node-7", draft: "Node-8",
                         write: { writes.append($0) }, close: { closed = true })) { tree in
            tree.enabled("Save", true)
            try tree.press("Save")
        }
        XCTAssertEqual(writes.count, 1)
        XCTAssertEqual(writes.first ?? nil, "node-8")
        XCTAssertTrue(closed)
    }

    func testHostedSheetOffersNoSaveForACaseOnlyChange() {
        let editor = TsLogin.DeviceNameEditor()
        let token = editor.offer(for: owner)
        hosted(sheet(editor: editor, token: token, saved: "node-7", draft: "Node-7")) { tree in
            tree.enabled("Save", false)
            tree.has(DeviceNameText.unchanged)
        }
    }

    private func sheet(editor: TsLogin.DeviceNameEditor, token: TsLogin.DeviceNameEditor.Token, saved: String?,
                       draft: String? = nil, live: (() -> TsLogin.KeyEditorContext?)? = nil,
                       readName: (() -> String?)? = nil,
                       confirmed: @escaping () -> Bool = { true },
                       write: @escaping (String?) -> Void = { _ in }, close: @escaping () -> Void = {}) -> DeviceNameSheet {
        DeviceNameSheet(editor: editor, token: token, openedIn: owner, readName: readName ?? { saved }, draft: draft,
                        live: live ?? { self.owner }, confirmed: confirmed, write: write, onClose: close)
    }

    private func hosted(_ view: DeviceNameSheet, check: (DeviceAX) throws -> Void) rethrows {
        let host = NSHostingView(rootView: view.environment(\.accessibilityEnabled, true))
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 540, height: 320),
                              styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        host.sizingOptions = []
        window.contentView = host
        window.makeKeyAndOrderFront(nil)
        defer { window.contentView = nil; window.close() }
        host.layoutSubtreeIfNeeded()
        RunLoop.current.run(until: Date(timeIntervalSinceNow: 0.05))
        host.layoutSubtreeIfNeeded()
        try check(DeviceAX(root: host))
    }
}

@MainActor
private struct DeviceAX {
    let root: NSObject

    /// Read fresh each time: a press changes the sheet, and the tree with it.
    private var nodes: [NSObject] {
        func descendants(_ element: NSObject) -> [NSObject] {
            let children = Self.attribute("accessibilityChildren", element) as? [NSObject] ?? []
            return children.flatMap { [$0] + descendants($0) }
        }
        return descendants(root)
    }

    private var captions: [String] {
        nodes.flatMap { node in
            ["accessibilityLabel", "accessibilityValue", "accessibilityHelp"].compactMap { Self.attribute($0, node) as? String }
        }
    }

    func has(_ strings: String..., file: StaticString = #filePath, line: UInt = #line) {
        for string in strings {
            XCTAssertTrue(captions.contains { $0.contains(string) }, "Missing \(string) in \(captions)", file: file, line: line)
        }
    }

    func lacks(_ strings: String..., file: StaticString = #filePath, line: UInt = #line) {
        for string in strings {
            XCTAssertFalse(captions.contains(string), "Unexpected \(string)", file: file, line: line)
        }
    }

    func enabled(_ label: String, _ expected: Bool, file: StaticString = #filePath, line: UInt = #line) {
        guard let node = button(label) else { return XCTFail("Missing button \(label) in \(captions)", file: file, line: line) }
        XCTAssertEqual(Self.boolean("isAccessibilityEnabled", node), expected, label, file: file, line: line)
    }

    func press(_ label: String) throws {
        let node = try XCTUnwrap(button(label), "Missing button \(label) in \(captions)")
        XCTAssertEqual(Self.boolean("accessibilityPerformPress", node), true, label)
        RunLoop.current.run(until: Date(timeIntervalSinceNow: 0.05))
        (root as? NSView)?.layoutSubtreeIfNeeded()
        RunLoop.current.run(until: Date(timeIntervalSinceNow: 0.05))
    }

    private func button(_ label: String) -> NSObject? {
        nodes.first {
            Self.attribute("accessibilityRole", $0) as? String == NSAccessibility.Role.button.rawValue
                && Self.attribute("accessibilityLabel", $0) as? String == label
        }
    }

    private static func attribute(_ name: String, _ node: NSObject) -> Any? {
        let selector = NSSelectorFromString(name)
        return node.responds(to: selector) ? node.perform(selector)?.takeUnretainedValue() : nil
    }

    private static func boolean(_ name: String, _ node: NSObject) -> Bool {
        let selector = NSSelectorFromString(name)
        guard node.responds(to: selector), let implementation = node.method(for: selector) else { return false }
        typealias Getter = @convention(c) (NSObject, Selector) -> ObjCBool
        return unsafeBitCast(implementation, to: Getter.self)(node, selector).boolValue
    }
}
