import AppKit
import CoreLocation
import CoreWLAN
import Observation

/// Reads the name of the Wi-Fi the Mac is joined to, for the two features that go by names (both off unless switched
/// on). macOS counts Wi-Fi names as location, so this needs Location Services: asked only when the user turns one of
/// them on, and only by the app (never the extension). Nothing is read, watched or asked while both are off.
/// The name is read afresh from the joined interface each time, never remembered from an earlier network, and never
/// logged.
@MainActor @Observable
final class WifiNames: NSObject, CLLocationManagerDelegate, CWEventDelegate {
    static let shared = WifiNames()

    enum Access: Equatable {
        /// Not asked yet.
        case notAsked
        /// Refused, or restricted on this Mac.
        case denied
        /// Location Services is off for the whole Mac.
        case off
        case allowed
    }
    enum Feature { case profiles, pause }

    private(set) var access = Access.notAsked
    /// The joined Wi-Fi at the last read; nil on a cable, offline, or when the name can't be read.
    private(set) var current: WifiNetwork?

    @ObservationIgnored private var manager: CLLocationManager?
    @ObservationIgnored private var needs: Set<Feature> = []
    @ObservationIgnored private var listeners: [Feature: () -> Void] = [:]

    /// Called when the name or the permission may have changed, while `feature` is on.
    func onChange(_ feature: Feature, _ run: @escaping () -> Void) { listeners[feature] = run }

    /// Starts or stops watching for `feature`. Cheap to call again.
    func need(_ feature: Feature, _ on: Bool) {
        guard needs.contains(feature) != on else { return }
        let was = !needs.isEmpty
        if on { needs.insert(feature) } else { needs.remove(feature) }
        guard was != !needs.isEmpty else { return }
        let client = CWWiFiClient.shared()
        if on {
            prepare()
            client.delegate = self
            for event in [CWEventType.ssidDidChange, .linkDidChange, .powerDidChange] { try? client.startMonitoringEvent(with: event) }
        } else {
            try? client.stopMonitoringAllEvents()
            current = nil
        }
    }

    /// The name on `interface` now. Nil without permission, and for any interface that isn't Wi-Fi.
    func read(interface: String?) -> WifiNetwork? {
        var found: WifiNetwork?
        if access == .allowed, let interface, let wifi = CWWiFiClient.shared().interface(withName: interface), wifi.powerOn() {
            found = WifiNetwork.read(wifi.ssid(), wifi.security())
        }
        if found != current { current = found }
        return found
    }

    /// Asks macOS for Location (the system shows its question once), or opens its settings once it was answered.
    func allow() {
        prepare()
        if access == .notAsked { manager?.requestWhenInUseAuthorization() } else { openSettings() }
    }

    func openSettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices") { NSWorkspace.shared.open(url) }
    }

    private func prepare() {
        guard manager == nil else { return }
        let m = CLLocationManager()
        m.delegate = self
        manager = m
        check()
    }

    private func check() {
        let now: Access = switch manager?.authorizationStatus {
        case .none, .notDetermined?: .notAsked
        case .denied?, .restricted?: CLLocationManager.locationServicesEnabled() ? .denied : .off
        default: CLLocationManager.locationServicesEnabled() ? .allowed : .off
        }
        if now != access { access = now }
    }

    private func changed() {
        check()
        for feature in needs { listeners[feature]?() }
    }

    nonisolated func locationManagerDidChangeAuthorization(_: CLLocationManager) { Task { @MainActor in self.changed() } }
    nonisolated func ssidDidChangeForWiFiInterface(withName _: String) { Task { @MainActor in self.changed() } }
    nonisolated func linkDidChangeForWiFiInterface(withName _: String) { Task { @MainActor in self.changed() } }
    nonisolated func powerStateDidChangeForWiFiInterface(withName _: String) { Task { @MainActor in self.changed() } }
}
