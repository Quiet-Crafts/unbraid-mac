import Foundation

/// The dormant device-name sheet's words and states, kept out of the view so its rules are proved without a screen.
/// The name rule is `TsLogin.deviceName`: this adds no second one.
nonisolated struct DeviceNameText: Equatable {
    /// Why the guard refused, in the words the sheet shows.
    enum Refusal: Equatable {
        case signedOut, serverChanged, closed, notConfirmed
    }

    // Android SettingsScreen.kt:1001-1010 again, with this Mac's words.
    static let title = "This Mac's name"
    static let subtitle = "The name this Mac asks your tailnet for"
    static let label = "Name"
    static let placeholder = "e.g. my-mac"
    /// Android SettingsScreen.kt:1009, verbatim.
    static let invalid = "Letters, digits and hyphens, up to 63"
    /// Android SettingsScreen.kt:1010 without its reconnect sentence: this sheet never reconnects.
    static let note = "If an admin renamed this Mac in Tailscale, that name stays."
    static let unchanged = "This is the name this Mac uses already."
    static let reset = "Reset to unbraid"
    static let save = "Save"
    static let cancel = "Cancel"
    static let unbraid = "unbraid"

    /// `Setup.localTailscaleName`: nil is the default name.
    let saved: String?
    /// What the name field holds.
    let typed: String
    /// True once the guard accepted the open at this sheet's context.
    var opened = false
    /// Set when the open or a save fence refused.
    var refusal: Refusal?

    /// The name this Mac uses today, in the case Tailscale keeps. A saved value the guard refuses is the default, as the
    /// compiler treats it.
    static func effective(_ saved: String?) -> String { stored(saved) ?? unbraid }
    var current: String { Self.effective(saved) }

    /// The name a save would really store, or nil when the guard refuses this one. Tailscale lowercases device names,
    /// so this sheet saves and compares in lower case: "Node-7" is "node-7".
    static func stored(_ raw: String?) -> String? { raw.flatMap(TsLogin.deviceName)?.lowercased() }

    /// The name the guard would store, or nil when it refuses this one.
    var target: String? { Self.stored(typed) }

    var canSave: Bool { opened && refusal == nil && target.map { $0 != current } == true }
    var canReset: Bool { opened && refusal == nil && current != Self.unbraid }
    var canCancel: Bool { true }

    /// The field's own caption: what is wrong with it, else what a save would change.
    var fieldError: String? {
        guard target == nil, typed.contains(where: { !$0.isWhitespace }) else { return nil }
        return Self.invalid
    }
    var fieldHint: String { target == current ? Self.unchanged : Self.note }
    /// The line under the buttons, once the guard has refused.
    var saveError: String? { refusal.map(Self.message) }

    /// Which refusal a live context earns, or nil while it still matches the one the sheet opened in.
    static func refusal(live: TsLogin.KeyEditorContext?, openedIn: TsLogin.KeyEditorContext) -> Refusal? {
        guard let live else { return .signedOut }
        // An erased identity is a signed-out Mac, whatever the server says.
        guard live.identity == openedIn.identity else { return .signedOut }
        guard TsLogin.sameServer(live.server, openedIn.server) else { return .serverChanged }
        guard live.operation == openedIn.operation else { return .closed }
        return nil
    }

    /// The line an open or save-admission fence shows when its guard no longer accepts the edit.
    static func refused(live: TsLogin.KeyEditorContext?, openedIn: TsLogin.KeyEditorContext) -> Refusal {
        refusal(live: live, openedIn: openedIn) ?? .closed
    }

    static func message(_ refusal: Refusal) -> String {
        switch refusal {
        case .signedOut: "Tailscale was signed out, so the name wasn't saved. Open this again to choose one."
        case .serverChanged: "This Mac uses a different Tailscale server now, so the name wasn't saved. Open this again to choose one."
        case .closed: "This edit is out of date, so the name wasn't saved. Open this again to choose one."
        case .notConfirmed: "Couldn't confirm that the VPN extension can save this name safely. The name wasn't saved."
        }
    }
}
