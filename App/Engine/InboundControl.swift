import Foundation
import Observation

/// "Let devices reach this Mac" in the app: what the extension has saved, the one connection that holds the way open,
/// and Off. The extension keeps the choice and shuts by itself; this opens it only when everything fits (`Inbound.Gate`).
@MainActor @Observable
final class InboundControl {
    static let shared = InboundControl()

    /// The saved choice as the extension last told it, and the node address it learnt.
    private(set) var choice = false { didSet { if !choice { sharing = false } } }
    private(set) var savedAddress: String?
    /// A change under way: true turning on, false turning off. Off is shown only once the extension answered.
    private(set) var saving: Bool?
    private(set) var failed = false
    /// The engine says it is open.
    private(set) var engineOpen = false
    private(set) var opened = false
    /// The user lets devices reach macOS's own Screen Sharing, File Sharing and Remote Login too. Goes with the choice.
    private(set) var sharing = false { didSet { defaults.set(sharing, forKey: "inboundSharing") } }
    /// The choice is on and sharing wanted, but the rules reach none of the three: the screen says so.
    private(set) var sharingBlocked = false

    @ObservationIgnored private var gate = Inbound.Gate()
    @ObservationIgnored private var session: EngineLink.Stream?
    /// Counts the taps on Off, so an On answered late changes nothing.
    @ObservationIgnored private var offs = 0
    /// Counts dropped connections, so a late answer of one says nothing about the next.
    @ObservationIgnored private var drops = 0
    /// The last report said shut. A quiet tailnet may send one only, so it is looked at once more a little later.
    @ObservationIgnored private var shut = false
    @ObservationIgnored private var recheck: Task<Void, Never>?
    /// Openings refused or lost since the last one that held or since none was wanted, and the wait before the next.
    @ObservationIgnored private var failures = 0
    @ObservationIgnored private var again: Task<Void, Never>?
    /// What the macOS firewall refuses, looked at every 20 seconds while the switch is on. Nil: it can't be told (yet),
    /// and nothing can be reached.
    @ObservationIgnored private var firewall: Firewall?
    @ObservationIgnored private var firewallWatch: Task<Void, Never>?
    @ObservationIgnored private lazy var changes = ChangeObserver(read: { [weak self] in
        guard let self else { return }
        let vpn = Connection.shared, store = Store.shared
        _ = (choice, saving, savedAddress, store.setup, store.accounts, store.pause, vpn.state, vpn.inboundRunning?.revision, vpn.inboundRunning?.watch)
    }, reconcile: { [weak self] in self?.reconcile() })

    private let defaults = UserDefaults.standard
    /// An Off the extension hasn't confirmed: asked again until it has.
    private var owesOff: Bool {
        get { defaults.bool(forKey: "inboundOffOwed") }
        set { defaults.set(newValue, forKey: "inboundOffOwed") }
    }
    private var marker: Inbound.Marker? {
        get { defaults.data(forKey: "inboundMarker").flatMap { try? JSONDecoder().decode(Inbound.Marker.self, from: $0) } }
        set { defaults.set(newValue.flatMap { try? JSONEncoder().encode($0) }, forKey: "inboundMarker") }
    }

    private init() {
        // A hint for the first connect after a launch, before the extension has answered. The extension takes out
        // any address it hasn't saved itself (`ConfigVet.inbound`).
        let shared = defaults.bool(forKey: "inboundSharing")
        savedAddress = defaults.string(forKey: "inboundAddress")
        choice = savedAddress != nil
        sharing = shared
    }

    /// macOS's own services too, on top of the choice. Another choice is another opening, made at once.
    func setSharing(_ on: Bool) {
        guard choice || !on else { return }
        sharing = on
        reconcile()
    }

    func start() {
        changes.start()
        Task { await load() }
    }

    /// The address the tunnel takes for [setup]: none while off, unknown or with Reach your tailnet off.
    func address(for setup: Setup) -> String? { choice && setup.home.tailscale ? savedAddress : nil }

    private func take(on: Bool, address: String?) {
        let on = on && !owesOff
        choice = on
        savedAddress = on ? address : nil
        defaults.set(savedAddress, forKey: "inboundAddress")
    }

    func load() async {
        if owesOff { return await turnOff().value }
        let before = offs
        let reply: [String: String]? = await EngineLink.call { $0.inbound(reply: $1) }
        guard let reply, before == offs, saving == nil else { return }
        take(on: reply["on"] == "1", address: reply["address"])
    }

    func turnOn() async {
        let at = DispatchTime.now().uptimeNanoseconds, before = offs
        (saving, failed, owesOff) = (true, false, false)
        sharing = false // asked about again, however the choice went before
        marker = Inbound.Marker(Store.shared.setup.home)
        let reply: [String: String]? = await EngineLink.call { $0.setInbound(true, at: at, reply: $1) }
        guard before == offs else { return }
        saving = nil
        guard reply?["result"] == "ok" else {
            // Whatever it saved is taken back.
            await turnOff().value
            failed = true
            return
        }
        take(on: true, address: savedAddress)
        await load()
    }

    /// Off counts at the tap: the connection that holds the way open goes here and now, and the extension is told.
    @discardableResult
    func turnOff() -> Task<Void, Never> {
        offs += 1
        drop()
        gate = Inbound.Gate()
        owesOff = true
        (saving, choice, savedAddress) = (false, false, nil)
        defaults.removeObject(forKey: "inboundAddress")
        let at = DispatchTime.now().uptimeNanoseconds, mine = offs
        return Task {
            let reply: [String: String]? = await EngineLink.call { $0.setInbound(false, at: at, reply: $1) }
            guard mine == offs else { return }
            saving = nil
            failed = reply?["result"] != "ok"
            if !failed { owesOff = false }
        }
    }

    /// The last thing before the app quits: devices keep their connections if unbraid is back at once (`Inbound.Held`).
    func quit() async {
        guard opened, let session else { return }
        await withCheckedContinuation { c in
            let once = ResumeOnce(c)
            session.tell { $0.quitInbound { once.resume() } }
            Task { try? await Task.sleep(for: .seconds(1)); once.resume() }
        }
    }

    /// Reach your tailnet off, a sign-out, another server or key, a new sign-in: the choice goes.
    func clear() {
        marker = nil
        sharing = false
        guard choice || saving == true else { return }
        turnOff()
    }

    /// The engine's report, with Tailscale's state.
    func report(state: String, engine: Int?, on: Bool?, address: String?) {
        if saving == nil, let on { take(on: on, address: address) }
        if engineOpen != (engine == 2) { engineOpen = engine == 2 }
        shut = state == "Running" && engine == 1
        countShut()
        reconcile()
        if shut, opened, recheck == nil {
            recheck = Task { [weak self] in
                try? await Task.sleep(for: .seconds(5))
                guard !Task.isCancelled else { return }
                self?.recheck = nil
                self?.countShut()
            }
        }
    }

    private func countShut() {
        if case .open(let key) = gate.report(shut: shut) { open(key) }
    }

    private func reconcile() {
        let store = Store.shared, vpn = Connection.shared
        let home = store.setup.home
        // Never on a stand-in for a setup that can't be read now: the files stay.
        if choice, !store.setupStandIn, marker?.holds(home) != true { return clear() }
        if vpn.state.phase != .on { engineOpen = false }
        watchFirewall(choice)
        var wanted: Inbound.Key?
        var blocked = false
        if choice, saving == nil, vpn.state.tsState == "Running", let firewall, let running = vpn.inboundRunning,
           let address = running.input.inbound, address == savedAddress {
            let bundle = Compiler.pattern(forPath: Bundle.main.bundlePath)
            var policy = Inbound.policy(running.input, selfBundle: bundle).refusing(firewall)
            // After the firewall: it has its say about macOS's own services as well.
            policy.sharing = sharing
            blocked = policy.sharing && !policy.reachesAnyService
            wanted = .init(watch: running.watch, revision: running.revision, policy: policy, address: address)
        }
        sharingBlocked = blocked
        if wanted == nil { failures = 0 }
        switch gate.next(wanted) {
        case .keep: break
        case .close: drop()
        case .open(let key): open(key)
        }
    }

    private func watchFirewall(_ on: Bool) {
        guard on else {
            firewallWatch?.cancel()
            (firewallWatch, firewall) = (nil, nil)
            return
        }
        guard firewallWatch == nil else { return }
        firewallWatch = Task { [weak self] in
            var failed = 0
            while !Task.isCancelled {
                let now = await Firewall.read()
                guard let self, !Task.isCancelled else { return }
                failed = now == nil ? failed + 1 : 0
                // A look or two that fail change nothing: closing ends the connections there are.
                if now != self.firewall, now != nil || failed == 3 {
                    self.firewall = now
                    self.reconcile()
                }
                try? await Task.sleep(for: .seconds(20))
            }
        }
    }

    private func drop() {
        drops += 1
        recheck?.cancel()
        recheck = nil
        session?.close()
        session = nil
        if opened { opened = false }
    }

    private func askAgain() {
        guard let wait = Inbound.Gate.again(after: failures) else { return }
        failures += 1
        again?.cancel()
        again = Task { [weak self] in
            try? await Task.sleep(for: wait)
            guard !Task.isCancelled else { return }
            self?.reconcile()
        }
    }

    private func open(_ key: Inbound.Key) {
        drop()
        let asked = Inbound.Open(revision: key.revision, policy: key.policy, at: DispatchTime.now().uptimeNanoseconds)
        guard let data = try? JSONEncoder().encode(asked) else { return }
        let mine = drops
        // This connection holds the way open: it closes with it, and with the app.
        session = EngineLink.subscribe(InboundEvents(), lost: { [weak self] in
            Task { @MainActor in
                guard let self, mine == self.drops else { return }
                self.drop()
                self.gate.failed()
                self.askAgain()
            }
        }) { proxy, reply in
            proxy.openInbound(data) { ok in
                reply(ok)
                if ok { Task { @MainActor [weak self] in if let self, mine == self.drops { (self.opened, self.failures) = (true, 0) } } }
            }
        }
    }
}

/// The opening's connection gets nothing back.
private nonisolated final class InboundEvents: NSObject, EngineEventsProtocol, Sendable {
    func connectionEvents(_ data: Data) {}
    func status() {}
    func logs(_ lines: [String]) {}
    func tailscale(_ data: Data) {}
    func lost() {}
}
