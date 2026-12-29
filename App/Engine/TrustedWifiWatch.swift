import Foundation
import Network
import Observation

/// The app's side of "Pause on trusted Wi-Fi": reads the joined Wi-Fi's name and tells the extension whether to trust it,
/// over one connection it keeps open while the switch is on (`WifiTrustGate`: closed, quiet or about another network,
/// and the home tunnel is on). The name never leaves the app. Off, nothing runs.
@MainActor @Observable
final class TrustedWifiWatch {
    /// What the Home access page says.
    private(set) var state = PauseWifiState.off
    /// The name the running engine goes by as trusted now; nil while the home tunnel is on.
    private(set) var pausedOn: String?

    @ObservationIgnored private weak var model: AppModel?
    @ObservationIgnored private var observer: ChangeObserver?
    @ObservationIgnored private var monitor: NWPathMonitor?
    @ObservationIgnored private var interface: String?
    @ObservationIgnored private var link: EngineLink.Held?
    @ObservationIgnored private var task: Task<Void, Never>?
    /// Keeps the repeats on time while paused: a napping app would let the extension's lease run out.
    @ObservationIgnored private var activity: (any NSObjectProtocol)?

    /// Soon after a change (the extension may see the new network a little later than the app), then every 10 s, well
    /// inside the extension's lease.
    private static let repeats: [Duration] = [.zero, .seconds(2), .seconds(6)]
    private static let steady: Duration = .seconds(10)

    func start(_ model: AppModel) {
        self.model = model
        // The test copy never reads this Mac's network.
        guard getenv("UNBRAID_PERF") == nil else { return }
        observer = ChangeObserver(read: { [weak self] in
            guard let m = self?.model else { return }
            _ = m.vpn.state.phase; _ = m.store.networks; _ = m.setup.home.pauseOnWifi; _ = m.setup.home.wg
        }, reconcile: { @MainActor [weak self] in self?.refresh() })
        observer?.start()
        // Another Wi-Fi, or the link gone or back: the word given before is taken back first, then looked at again.
        WifiNames.shared.onChange(.pause) { [weak self] in
            self?.drop()
            self?.refresh()
        }
        refresh()
    }

    private var on: Bool { model?.setup.home.pauseOnWifi == true && model?.setup.home.wg != nil }

    private func refresh() {
        task?.cancel(); task = nil
        WifiNames.shared.need(.pause, on)
        guard on else {
            monitor?.cancel(); monitor = nil; interface = nil
            // Closing the connection takes back anything vouched for.
            drop()
            show(.off, paused: false)
            return
        }
        if monitor == nil {
            let m = NWPathMonitor()
            m.pathUpdateHandler = { [weak self] path in
                let name = path.status == .satisfied ? path.availableInterfaces.first { $0.type == .wifi || $0.type == .wiredEthernet }?.name : nil
                Task { @MainActor in
                    self?.interface = name
                    self?.refresh()
                }
            }
            m.start(queue: DispatchQueue(label: "app.unbraid.trustedwifi"))
            monitor = m
        }
        task = Task { [weak self] in
            var waits = Self.repeats
            while !Task.isCancelled {
                try? await Task.sleep(for: waits.isEmpty ? Self.steady : waits.removeFirst())
                guard !Task.isCancelled, let self else { return }
                await self.vouch()
            }
        }
    }

    private func drop() {
        link?.close()
        link = nil
    }

    private func look(_ model: AppModel, interface: String?) -> PauseWifiState {
        PauseWifiState.of(model.setup, rules: model.store.networks, connected: model.vpn.state.phase == .on,
                          allowed: WifiNames.shared.access == .allowed, wifi: WifiNames.shared.read(interface: interface))
    }

    private func vouch() async {
        guard let model else { return }
        let link = self.link ?? EngineLink.Held()
        self.link = link
        // Which network first, then its name: a change in between makes the word worthless, not wrong.
        let epoch: Int? = await link.ask { $0.wifiEpoch(reply: $1) }
        guard !Task.isCancelled else { return }
        let name = interface
        let state = look(model, interface: name)
        guard let epoch else {
            // No answer: whatever it held ends with this connection.
            drop()
            show(state, paused: false)
            return
        }
        let trusted = if case .paused = state { true } else { false }
        let home = model.setup.home.wg?.publicKey ?? ""
        var holds: Bool? = await link.ask { $0.vouchWifi(epoch, home: home, interface: name ?? "", trusted: trusted, reply: $1) }
        guard !Task.isCancelled else { return }
        // Read again after the answer: another Wi-Fi by now takes the word straight back.
        if trusted, holds == true, look(model, interface: name) != state {
            drop()
            holds = false
        }
        if holds == nil { drop() }
        show(state, paused: trusted && holds == true)
    }

    private func show(_ state: PauseWifiState, paused: Bool) {
        if self.state != state { self.state = state }
        let name: String? = if paused, case .paused(let n) = state { n } else { nil }
        if pausedOn != name { pausedOn = name }
        if paused, activity == nil {
            activity = ProcessInfo.processInfo.beginActivity(options: .userInitiatedAllowingIdleSystemSleep, reason: "Home tunnel paused on a trusted Wi-Fi")
        } else if !paused, let a = activity {
            ProcessInfo.processInfo.endActivity(a)
            activity = nil
        }
    }
}
