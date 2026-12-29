/// What "Pause on trusted Wi-Fi" says now, and whether the app vouches for the Wi-Fi: only `.paused` does.
nonisolated enum PauseWifiState: Equatable, Sendable {
    case off
    case notConnected
    case noLocation
    case notOnWifi
    case insecure(String)
    case untrusted(String)
    case paused(String)

    static func of(_ setup: Setup, rules: NetworkRules, connected: Bool, allowed: Bool, wifi: WifiNetwork?) -> Self {
        guard setup.home.pauseOnWifi == true, let peer = setup.home.wg?.publicKey else { return .off }
        guard connected else { return .notConnected }
        guard allowed else { return .noLocation }
        guard let wifi else { return .notOnWifi }
        guard wifi.pausable else { return .insecure(wifi.name) }
        // Byte for byte: names that only look or compare the same are another Wi-Fi.
        return rules.trusted(for: peer).contains { $0.utf8.elementsEqual(wifi.name.utf8) } ? .paused(wifi.name) : .untrusted(wifi.name)
    }
}
