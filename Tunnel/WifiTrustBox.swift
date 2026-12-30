import Foundation

/// The extension's side of "Pause on trusted Wi-Fi": `WifiTrustGate` behind a lock, one for the process, and the engine
/// told when its answer changes. Never held while anything is called out to, so the engine can ask from any thread.
final class WifiTrustBox: @unchecked Sendable {
    private let lock = NSLock()
    private var gate = WifiTrustGate()
    private let timer = DispatchQueue(label: "app.unbraid.wifitrust")
    /// The engine's answer may differ now; `withdrawn`: connections made directly must not live on.
    private let changed: @Sendable (_ withdrawn: Bool) -> Void

    init(_ changed: @escaping @Sendable (Bool) -> Void) { self.changed = changed }

    var trusted: Bool { lock.withLock { gate.trusted() } }
    var epoch: Int { lock.withLock { gate.epoch } }

    func network(_ identity: String?, wifi: String?) { if lock.withLock({ gate.network(identity, wifi: wifi) }) { changed(true) } }
    func interrupted() { if lock.withLock({ gate.changed() }) { changed(true) } }
    func runs(_ home: String?) { if lock.withLock({ gate.runs(home) }) { changed(true) } }
    func sleep() { if lock.withLock({ gate.sleep() }) { changed(true) } }
    func wake() { if lock.withLock({ gate.wake() }) { changed(true) } }
    func gone(_ app: UUID) { if lock.withLock({ gate.gone(app) }) { changed(true) } }

    func vouch(epoch: Int, home: String, interface: String, trusted: Bool, by app: UUID) -> Bool {
        let answer = lock.withLock { gate.vouch(epoch: epoch, home: home, interface: interface, trusted: trusted, by: app) }
        if answer.changed { changed(!answer.holds) }
        if answer.holds {
            // Looked at once the lease is up: an app that has gone quiet loses it.
            let c = WifiTrustGate.lease.components
            // Wall time: it goes on through sleep.
            timer.asyncAfter(wallDeadline: .now() + .seconds(Int(c.seconds)) + .milliseconds(100)) { [weak self] in
                guard let self, self.lock.withLock({ self.gate.expire() }) else { return }
                self.changed(true)
            }
        }
        return answer.holds
    }
}
