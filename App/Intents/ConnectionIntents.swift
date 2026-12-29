import AppIntents
import Foundation

/// The delegate hands over the same model the windows use after normal launch has run.
@MainActor enum AutomationApp {
    static var launched: AppModel?
    /// A shortcut has asked for something: a launch for it leaves the window closed.
    private(set) static var asked = false
    private static let started = ContinuousClock.now

    static func ready(until deadline: ContinuousClock.Instant = .now + .seconds(15)) async throws -> AppModel {
        asked = true
        try await wait(until: deadline, failure: .notReady) {
            guard let model = launched, model.vpn.tunnel.statusLoaded else { return false }
            if model.store.isHeld { model.store.reloadHeld() }
            guard !model.store.setupStandIn else { return false }
            // An existing connection may still be taken over. Don't read it as Off or start a new one.
            let vpn = model.vpn
            return vpn.state.phase != .off || vpn.tunnel.status == .disconnected || vpn.tunnel.status == .invalid
        }
        // Just after the launch, a VPN that is on reads as connecting until the app has taken it over.
        try? await wait(until: min(deadline, started + .seconds(15)), failure: .notReady) { launched?.vpn.state.phase != .connecting }
        try Task.checkCancellation()
        guard let launched else { throw Automation.Failure.notReady }
        return launched
    }

    static func wait(until deadline: ContinuousClock.Instant, failure: Automation.Failure,
                     for condition: () throws -> Bool) async throws {
        while ContinuousClock.now < deadline {
            try Task.checkCancellation()
            if try condition() { return }
            try await Task.sleep(until: min(deadline, .now + .milliseconds(100)), clock: .continuous)
        }
        throw failure
    }
}

nonisolated struct TurnOnUnbraidIntent: AppIntent {
    static let title: LocalizedStringResource = "Turn On unbraid"
    static let description = IntentDescription("Turn on unbraid or resume it after a pause.")

    @MainActor func perform() async throws -> some IntentResult {
        let model = try await AutomationApp.ready()
        let vpn = model.vpn
        func on() -> Bool { Automation.isOn(vpn.state.phase, vpn.state.runState.standIn) }
        if on() { return .result() }
        guard model.canConnect else { throw Automation.Failure.noSetup }
        guard model.store.disclosed, model.store.termsAccepted, !model.disclosure, !model.store.tourPending else {
            throw Automation.Failure.firstStart
        }

        let deadline = ContinuousClock.now + .seconds(30)
        func checkSetup() throws {
            if vpn.tunnel.ext == .needsApproval || vpn.tunnel.profile == nil { throw Automation.Failure.firstStart }
            if vpn.tunnel.ext == .needsRestart { throw Automation.Failure.restartRequired }
            if Automation.wouldEnrollTailscale(model.setup) { throw Automation.Failure.firstStart }
        }
        try checkSetup()
        if vpn.state.phase != .connecting { model.connect() }
        try await AutomationApp.wait(until: deadline, failure: .didntTurnOn) {
            if on() { return true }
            try checkSetup()
            return false
        }
        return .result()
    }
}

nonisolated enum UnbraidPauseMinutes: String, AppEnum {
    case five, fifteen, hour, untilResumed

    static let typeDisplayRepresentation: TypeDisplayRepresentation = "Pause Length"
    static let caseDisplayRepresentations: [Self: DisplayRepresentation] = [
        .five: "5 Minutes", .fifteen: "15 Minutes", .hour: "1 Hour", .untilResumed: "Until Resumed"
    ]

    var minutes: Int {
        switch self {
        case .five: 5
        case .fifteen: 15
        case .hour: 60
        case .untilResumed: 0
        }
    }
}

struct PauseUnbraidIntent: AppIntent {
    static let title: LocalizedStringResource = "Pause unbraid"
    static let description = IntentDescription("Pause unbraid for a set time or until you resume it.")
    /// Not from the lock screen (Siri): only turning unbraid on is for everybody.
    static let authenticationPolicy: IntentAuthenticationPolicy = .requiresAuthentication

    @Parameter(title: "Minutes", default: .fifteen) var minutes: UnbraidPauseMinutes
    @Parameter(title: "Ask First", default: true) var askFirst: Bool

    @MainActor func perform() async throws -> some IntentResult {
        let model = try await AutomationApp.ready()
        guard model.vpn.state.phase == .on else { throw Automation.Failure.notOn }
        if askFirst { try await requestConfirmation(dialog: "Pause unbraid?") }
        // Not while unbraid quits: a pause started now would outlive the app that resumes it.
        guard AutomationApp.launched != nil else { throw Automation.Failure.notReady }
        guard model.vpn.state.phase == .on else { throw Automation.Failure.notOn }
        let began = Date.now
        model.pause(minutes.minutes)
        try await AutomationApp.wait(until: .now + .seconds(30), failure: .didntPause) {
            let state = model.vpn.state
            guard state.phase == .paused, state.pausedAt >= began else { return false }
            let length = state.pausedUntil.map { $0.timeIntervalSince(state.pausedAt) }
            return minutes.minutes == 0 ? length == nil : length.map { abs($0 - Double(minutes.minutes * 60)) < 1 } == true
        }
        return .result()
    }
}

nonisolated struct GetUnbraidStatusIntent: AppIntent {
    static let title: LocalizedStringResource = "Get unbraid Status"
    static let description = IntentDescription("Get the connection status and the name of the profile in use.")
    static let authenticationPolicy: IntentAuthenticationPolicy = .requiresAuthentication

    @MainActor func perform() async throws -> some IntentResult & ReturnsValue<String> {
        let model = try await AutomationApp.ready()
        let phase = model.vpn.state.phase
        let profile = phase == .on && model.setup.pendingSwitch != nil ? model.vpn.running?.profile : model.setup.profile
        return .result(value: Automation.status(phase, offline: model.vpn.state.runState.standIn == .denyAll, profile: profile))
    }
}

nonisolated struct UnbraidShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(intent: TurnOnUnbraidIntent(), phrases: ["Turn on \(.applicationName)"],
                    shortTitle: "Turn On", systemImageName: "power")
        AppShortcut(intent: PauseUnbraidIntent(), phrases: ["Pause \(.applicationName)"],
                    shortTitle: "Pause", systemImageName: "pause.fill")
        AppShortcut(intent: GetUnbraidStatusIntent(), phrases: ["Get \(.applicationName) status"],
                    shortTitle: "Status", systemImageName: "shield")
        AppShortcut(intent: SwitchUnbraidProfileIntent(), phrases: ["Switch profile in \(.applicationName)"],
                    shortTitle: "Switch Profile", systemImageName: "person.crop.square")
    }
}
