import Foundation
import Observation

/// The saved ranges go into the next configuration. Only the extension knows which ones are here.
@MainActor @Observable
final class LocalNetworksControl {
    static let shared = LocalNetworksControl()
    private(set) var choice = UserDefaults.standard.stringArray(forKey: "localNetworksOn") ?? []
    private(set) var saving: Bool?
    private(set) var failed: ExitNodeOffer.Failure?
    private(set) var states: [LocalNetworks.State] = []
    @ObservationIgnored private var changesMade = 0
    @ObservationIgnored private lazy var changes = ChangeObserver(read: { [weak self] in
        let store = Store.shared
        _ = (self?.choice, self?.saving, store.setup, store.setupStandIn)
    }, reconcile: { [weak self] in self?.reconcile() })

    private func reconcile() {
        let store = Store.shared
        if !store.setupStandIn, marker?.holds(store.setup.home) != true { clear() }
    }

    private let defaults = UserDefaults.standard
    private var owesOff: Bool {
        get { defaults.bool(forKey: "localNetworksOffOwed") }
        set { defaults.set(newValue, forKey: "localNetworksOffOwed") }
    }
    private var marker: Inbound.Marker? {
        get { defaults.data(forKey: "localNetworksMarker").flatMap { try? JSONDecoder().decode(Inbound.Marker.self, from: $0) } }
        set { defaults.set(newValue.flatMap { try? JSONEncoder().encode($0) }, forKey: "localNetworksMarker") }
    }

    func start() {
        changes.start()
        Task { await load() }
    }

    func offers(_ setup: Setup) -> [String] { setup.home.tailscale && !owesOff ? choice : [] }

    private func take(_ ranges: [String]) {
        guard choice != ranges else { return }
        choice = ranges
        defaults.set(ranges, forKey: "localNetworksOn")
    }

    @discardableResult
    func load() async -> [LocalNetworks.Row]? {
        if owesOff { await turnOff().value }
        let before = changesMade
        let reply: [String: String]? = await EngineLink.call { $0.localNetworks(reply: $1) }
        guard before == changesMade, saving == nil, !owesOff, let json = reply?["rows"],
              let rows = try? JSONDecoder().decode([LocalNetworks.Row].self, from: Data(json.utf8)) else { return nil }
        take(Set(rows.filter(\.chosen).map(\.range)).sorted())
        return rows
    }

    func save(_ wanted: [String: LocalNetworks.Kind]) async {
        if wanted.isEmpty { return await turnOff().value }
        let home = Store.shared.setup.home
        guard home.tailscale, saving == nil, !owesOff else { return }
        changesMade += 1
        let at = DispatchTime.now().uptimeNanoseconds, mine = changesMade
        (saving, failed, marker) = (true, nil, Inbound.Marker(home))
        let reply: [String: String]? = await EngineLink.call { $0.setLocalNetworks(wanted.mapValues(\.rawValue), at: at, reply: $1) }
        guard mine == changesMade else { return }
        saving = nil
        guard reply?["result"] == "ok" else {
            // A refused edit leaves the old choice intact. A lost reply may mean it was saved.
            if reply == nil { await turnOff().value }
            if failed == nil && changesMade == mine + (reply == nil ? 1 : 0) { failed = .on }
            return
        }
        take(wanted.keys.sorted())
    }

    @discardableResult
    func turnOff() -> Task<Void, Never> {
        changesMade += 1
        owesOff = true
        saving = false
        take([])
        states = []
        let at = DispatchTime.now().uptimeNanoseconds, mine = changesMade
        return Task {
            let reply: [String: String]? = await EngineLink.call { $0.setLocalNetworks([:], at: at, reply: $1) }
            guard mine == changesMade else { return }
            saving = nil
            failed = reply?["result"] == "ok" ? nil : .off
            if failed == nil { owesOff = false }
        }
    }

    func clear() {
        marker = nil
        if !choice.isEmpty || saving == true { turnOff() }
    }

    func report(_ states: [LocalNetworks.State]?) {
        guard let states, !owesOff else { return }
        if saving == nil { take(states.map(\.range).sorted()) }
        if self.states != states { self.states = states }
    }
}
