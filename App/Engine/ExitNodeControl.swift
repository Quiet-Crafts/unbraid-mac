import Foundation
import Observation

/// "Offer this Mac as an exit node" in the app: the choice the extension has saved, Off, and what the engine reports
/// of Tailscale's approval. The extension keeps the choice and opens the engine's sharing gate by itself; this tells
/// it and asks the engine configuration to offer this Mac (`Compiler.Input.exitNode`).
@MainActor @Observable
final class ExitNodeControl {
    static let shared = ExitNodeControl()

    /// The saved choice as the extension last told it.
    private(set) var choice = false
    /// A change under way: true turning on, false turning off. Off is shown only once the extension answered.
    private(set) var saving: Bool?
    private(set) var failed: ExitNodeOffer.Failure?
    /// Tailscale lets this Mac be used as an exit node, as the engine reports it.
    private(set) var approved: Bool?

    /// Counts the taps on Off, so an On answered late changes nothing.
    @ObservationIgnored private var offs = 0
    @ObservationIgnored private lazy var changes = ChangeObserver(read: { [weak self] in
        let store = Store.shared
        _ = (self?.choice, self?.saving, store.setup, store.setupStandIn)
    }, reconcile: { [weak self] in self?.reconcile() })

    private let defaults = UserDefaults.standard
    /// An Off the extension hasn't confirmed: asked again until it has.
    private var owesOff: Bool {
        get { defaults.bool(forKey: "exitNodeOffOwed") }
        set { defaults.set(newValue, forKey: "exitNodeOffOwed") }
    }
    /// The control server and key the choice was made under.
    private var marker: Inbound.Marker? {
        get { defaults.data(forKey: "exitNodeMarker").flatMap { try? JSONDecoder().decode(Inbound.Marker.self, from: $0) } }
        set { defaults.set(newValue.flatMap { try? JSONEncoder().encode($0) }, forKey: "exitNodeMarker") }
    }

    private init() {
        // A hint for the first connect after a launch, before the extension has answered: the extension takes the
        // option out of a configuration when it hasn't saved the choice (`ConfigVet.exitNode`).
        choice = defaults.bool(forKey: "exitNodeOn")
    }

    func start() {
        changes.start()
        Task { await load() }
    }

    /// Whether the engine configuration for [setup] offers this Mac: never while off, with Reach your tailnet off or
    /// with an exit node in use.
    func offers(_ setup: Setup) -> Bool { choice && setup.home.tailscale && Compiler.activeExit(setup) == nil }

    /// The extension's sharing gate is open: the engine that runs was built to offer this Mac, and the choice is still on.
    var sharing: Bool { choice && Connection.shared.offersExitNode }

    private func take(_ on: Bool) {
        let on = on && !owesOff
        if choice != on { choice = on }
        defaults.set(on, forKey: "exitNodeOn")
    }

    func load() async {
        if owesOff { return await turnOff().value }
        let before = offs
        let reply: [String: String]? = await EngineLink.call { $0.exitNode(reply: $1) }
        guard let reply, before == offs, saving == nil else { return }
        take(reply["on"] == "1")
    }

    /// Needs Reach your tailnet, and no exit node in use: this Mac is nobody's exit while it uses one.
    func turnOn() async {
        let home = Store.shared.setup.home
        guard home.tailscale, Compiler.activeExit(Store.shared.setup) == nil, saving == nil else { return }
        let at = DispatchTime.now().uptimeNanoseconds, before = offs
        (saving, failed, owesOff) = (true, nil, false)
        marker = Inbound.Marker(home)
        let reply: [String: String]? = await EngineLink.call { $0.setExitNode(true, at: at, reply: $1) }
        guard before == offs else { return }
        saving = nil
        guard reply?["result"] == "ok" else {
            // Whatever it saved is taken back.
            await turnOff().value
            if before + 1 == offs, failed == nil { failed = .on }
            return
        }
        take(true)
    }

    /// Off counts at the tap; the extension closes its gate before it answers, and the app reloads the configuration
    /// without the option, as files does.
    @discardableResult
    func turnOff() -> Task<Void, Never> {
        offs += 1
        owesOff = true
        (saving, choice) = (false, false)
        defaults.set(false, forKey: "exitNodeOn")
        let at = DispatchTime.now().uptimeNanoseconds, mine = offs
        return Task {
            let reply: [String: String]? = await EngineLink.call { $0.setExitNode(false, at: at, reply: $1) }
            guard mine == offs else { return }
            saving = nil
            failed = reply?["result"] == "ok" ? nil : .off
            if failed == nil { owesOff = false }
        }
    }

    /// Reach your tailnet off, a sign-out, another server or key, a new sign-in: the choice goes.
    func clear() {
        marker = nil
        guard choice || saving == true else { return }
        turnOff()
    }

    /// The extension's word, with Tailscale's.
    func report(on: Bool?, approved: Bool?) {
        if saving == nil, let on { take(on) }
        if self.approved != approved { self.approved = approved }
    }

    private func reconcile() {
        let store = Store.shared
        // Never on a stand-in for a setup that can't be read now.
        if choice, !store.setupStandIn, marker?.holds(store.setup.home) != true { return clear() }
    }
}
