import Foundation
import SystemConfiguration

/// Which VPN apps macOS has connected or connecting now, unbraid left out. Asked only when a pause without a tunnel starts
/// and when it would end by itself: macOS runs one VPN app at a time, so connecting then would turn the other one off.
/// A profile's `isEnabled` can't say it: several stay enabled at once. Asking starts nothing.
nonisolated enum OtherVpn {
    /// macOS answers one by one and may take its time: never on the main thread, and one waiting thread at most.
    private static let queue = DispatchQueue(label: "app.unbraid.othervpn")

    /// The profiles' ids, or nil when macOS didn't answer in time or couldn't tell.
    static func running() async -> Set<String>? {
        let found = Found()
        _ = await bounded(2) {
            await withCheckedContinuation { done in queue.async { found.set(read()); done.resume() } }
        }
        return found.value
    }

    /// Whether another VPN came on since the pause began. One that ran next to unbraid before it (`before`) can do so
    /// again; nothing known about either moment changes nothing.
    static func tookOver(before: Set<String>?, now: Set<String>?) -> Bool {
        guard let before, let now else { return false }
        return !now.subtracting(before).isEmpty
    }

    /// From a network service's saved `Interface` entry: a VPN app's profile, and not unbraid's own.
    static func isOther(_ interface: [String: Any], own: String) -> Bool {
        interface["Type"] as? String == "VPN" && interface["SubType"] as? String != own
    }

    static func isOn(_ status: SCNetworkConnectionStatus) -> Bool { status == .connected || status == .connecting }

    private static func read() -> Set<String>? {
        guard let own = Bundle.main.bundleIdentifier, let store = SCDynamicStoreCreate(nil, "unbraid" as CFString, nil, nil),
              let keys = SCDynamicStoreCopyKeyList(store, "Setup:/Network/Service/[^/]+/Interface" as CFString) as? [String] else { return nil }
        var all: [String: SCNetworkConnectionStatus] = [:]
        for key in keys {
            guard let interface = SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any], isOther(interface, own: own),
                  let id = key.split(separator: "/").dropLast().last.map(String.init) else { continue }
            // Without a callback macOS answers "invalid" for every VPN app.
            all[id] = SCNetworkConnectionCreateWithServiceID(nil, id as CFString, { _, _, _ in }, nil).map(SCNetworkConnectionGetStatus) ?? .invalid
        }
        return on(all)
    }

    /// One VPN macOS can't tell about makes the whole answer unknown: read as off, it would look like it came on later.
    static func on(_ all: [String: SCNetworkConnectionStatus]) -> Set<String>? {
        all.values.contains(.invalid) ? nil : Set(all.filter { isOn($0.value) }.keys)
    }

    private final class Found: @unchecked Sendable {
        private let lock = NSLock()
        private var ids: Set<String>?
        func set(_ v: Set<String>?) { lock.withLock { ids = v } }
        var value: Set<String>? { lock.withLock { ids } }
    }
}

/// The picker watches interface state even when the address and range stay the same.
nonisolated enum LocalNetworkChanges {
    private final class Callback: Sendable {
        let changed: @MainActor ([String]) -> Void
        init(_ changed: @escaping @MainActor ([String]) -> Void) { self.changed = changed }
    }

    static func watch(_ changed: @escaping @MainActor ([String]) -> Void) -> SCDynamicStore? {
        let callback = Callback(changed)
        var context = SCDynamicStoreContext(version: 0, info: Unmanaged.passUnretained(callback).toOpaque(), retain: {
            _ = Unmanaged<Callback>.fromOpaque($0).retain()
            return $0
        }, release: {
            Unmanaged<Callback>.fromOpaque($0).release()
        }, copyDescription: nil)
        let pattern = "State:/Network/Interface/en[0-9]+/(Link|IPv4|AirPort)$"
        guard let store = SCDynamicStoreCreate(nil, "unbraid" as CFString, { _, keys, info in
            guard let info, let changedKeys = keys as? [String] else { return }
            let callback = Unmanaged<Callback>.fromOpaque(info).takeUnretainedValue()
            MainActor.assumeIsolated { callback.changed(changedKeys) }
        }, &context), SCDynamicStoreSetNotificationKeys(store, nil, [pattern] as CFArray),
            SCDynamicStoreSetDispatchQueue(store, .main) else { return nil }
        return store
    }
}

/// Says when a Wi-Fi's sign-in page is done with (a hotel's, a train's). The connection starts to work then, with the same
/// network as before, so nothing else tells. macOS looks for such pages itself and keeps what it finds in its own
/// records; reading them sends nothing.
nonisolated final class WifiSignIn: @unchecked Sendable {
    /// The interfaces whose sign-in page was still open when last read.
    struct Pages {
        private var open: Set<String> = []

        /// True when a page seen open before is now closed on an interface that is still there.
        mutating func finished(_ now: [String: Bool]) -> Bool {
            let done = open.contains { now[$0] == false }
            open = Set(now.filter(\.value).keys)
            return done
        }
    }

    private static let pattern = "State:/Network/Interface/[^/]+/CaptiveNetwork"
    private let queue = DispatchQueue(label: "app.unbraid.wifisignin")
    private var store: SCDynamicStore?
    private var pages = Pages()
    private var onDone: (@Sendable () -> Void)?

    /// Kept for the life of the app: macOS's callback holds this object without owning it.
    func start(_ done: @escaping @Sendable () -> Void) {
        queue.async { [self] in
            guard store == nil else { return }
            var context = SCDynamicStoreContext(version: 0, info: Unmanaged.passUnretained(self).toOpaque(), retain: nil, release: nil, copyDescription: nil)
            guard let s = SCDynamicStoreCreate(nil, "unbraid" as CFString, { _, _, info in
                guard let info else { return }
                Unmanaged<WifiSignIn>.fromOpaque(info).takeUnretainedValue().read()
            }, &context), SCDynamicStoreSetNotificationKeys(s, nil, [Self.pattern] as CFArray),
                SCDynamicStoreSetDispatchQueue(s, queue) else { return Log.info("network: macOS doesn't say when a Wi-Fi sign-in page closes") }
            store = s
            onDone = done
            read()
        }
    }

    private func read() {
        guard let store, let all = SCDynamicStoreCopyMultiple(store, nil, [Self.pattern] as CFArray) as? [String: [String: Any]] else { return }
        if pages.finished(all.mapValues { $0["WaitingOnUI"] as? Bool ?? false }) { onDone?() }
    }
}
