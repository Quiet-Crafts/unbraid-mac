import AppIntents
import Foundation

nonisolated struct UnbraidProfileEntity: AppEntity {
    static let typeDisplayRepresentation: TypeDisplayRepresentation = "Profile"
    static let defaultQuery = UnbraidProfileQuery()

    let id: String
    var displayRepresentation: DisplayRepresentation { .init(title: "\(id)") }
}

nonisolated struct UnbraidProfileQuery: EntityQuery {
    @MainActor func entities(for identifiers: [String]) async throws -> [UnbraidProfileEntity] {
        let model = try await AutomationApp.ready()
        let ids = Set(model.setup.profiles.map(\.id))
        return try identifiers.map { id in
            guard ids.contains(id) else { throw Automation.Failure.profileGone }
            return UnbraidProfileEntity(id: id)
        }
    }

    @MainActor func suggestedEntities() async throws -> [UnbraidProfileEntity] {
        let model = try await AutomationApp.ready()
        return model.setup.profiles.map { UnbraidProfileEntity(id: $0.id) }
    }
}

struct SwitchUnbraidProfileIntent: AppIntent {
    static let title: LocalizedStringResource = "Switch Profile"
    static let description = IntentDescription("Switch to a saved unbraid profile.")
    static let authenticationPolicy: IntentAuthenticationPolicy = .requiresAuthentication

    @Parameter(title: "Profile") var profile: UnbraidProfileEntity
    static var parameterSummary: some ParameterSummary { Summary("Switch to \(\.$profile)") }

    @MainActor private final class Attempt {
        var waiting = true
        /// unbraid asked the user something about it: that question stays open after the shortcut has ended.
        var asked = false
        var applied: Bool?
    }

    @MainActor func perform() async throws -> some IntentResult {
        let model = try await AutomationApp.ready()
        let id = profile.id
        let deadline = ContinuousClock.now + .seconds(30)

        if let name = try Automation.profileToSwitch(id, in: model.setup) {
            func canSwitch() -> Bool {
                !Automation.wouldEnrollTailscale(model.setup, profile: name)
            }
            guard canSwitch() else { throw Automation.Failure.switchInApp }
            let attempt = Attempt()
            defer { attempt.waiting = false }
            let previousQuestion = model.limitAsk
            model.switchProfile(name, wanted: {
                (attempt.asked || attempt.waiting && ContinuousClock.now < deadline) && canSwitch() && model.setup.profiles.contains { $0.id == id }
            }, finished: { attempt.applied = $0 })
            try await AutomationApp.wait(until: deadline, failure: .didntSwitch) {
                guard model.setup.profiles.contains(where: { $0.id == id }) else { throw Automation.Failure.profileGone }
                if attempt.applied == nil, model.limitAsk != nil, model.limitAsk !== previousQuestion {
                    attempt.asked = true
                    throw Automation.Failure.switchInApp
                }
                if attempt.applied == false || model.refusedProfile == name { throw Automation.Failure.didntSwitch }
                return attempt.applied == true && model.setup.profile == name && model.store.widgetSetupReady &&
                    (model.setup.pendingSwitch == nil || model.vpn.state.phase == .paused)
            }
        } else if model.setup.pendingSwitch == nil {
            // In use already. A switch by network that is about to happen gives way, as with a click on it in the app.
            model.switchProfile(id)
        } else if model.vpn.state.phase != .paused {
            // A switch already under way can still be refused. Leave it alone and wait for the result.
            try await AutomationApp.wait(until: deadline, failure: .didntSwitch) {
                guard model.setup.profile == id else { throw Automation.Failure.didntSwitch }
                return model.store.widgetSetupReady && (model.setup.pendingSwitch == nil || model.vpn.state.phase == .paused)
            }
        }
        return .result()
    }
}
