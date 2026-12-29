import CoreWLAN

/// The Wi-Fi the Mac is on: its name, and whether it needs a password to join.
nonisolated struct WifiNetwork: Equatable, Sendable {
    var name: String
    var secured: Bool
    /// A password, but of the first WPA or a mode that still lets it in: enough for a profile, not for a pause.
    var old = false

    /// Byte for byte: names that only compare equal (another spelling of an accent) are another Wi-Fi.
    static func == (a: Self, b: Self) -> Bool { a.name.utf8.elementsEqual(b.name.utf8) && a.secured == b.secured && a.old == b.old }

    /// What "Pause on trusted Wi-Fi" asks for, in the words on screen: WPA2 or newer.
    var pausable: Bool { secured && !old }

    private static func modern(_ security: CWSecurity) -> Bool {
        switch security {
        case .wpa2Personal, .wpa3Personal, .wpa3Transition, .wpa2Enterprise, .wpa3Enterprise: true
        default: false
        }
    }

    /// Whether this security proves a password or a certificate was needed. Open networks, encryption without a
    /// password (OWE), WEP and anything unknown are not: another network could copy the name.
    static func secured(_ security: CWSecurity) -> Bool {
        switch security {
        case .wpaPersonal, .wpaPersonalMixed, .wpa2Personal, .personal, .wpaEnterprise, .wpaEnterpriseMixed,
             .wpa2Enterprise, .enterprise, .wpa3Personal, .wpa3Enterprise, .wpa3Transition: true
        default: false
        }
    }

    /// What was read, or nil when the name is missing (no permission, no Wi-Fi) or can't be one.
    static func read(_ name: String?, _ security: CWSecurity) -> WifiNetwork? {
        name.flatMap(NetworkRules.wifiName).map {
            WifiNetwork(name: $0, secured: secured(security), old: secured(security) && !modern(security))
        }
    }

    enum NamePurpose { case profile, trust }

    static func nameActions(current: Self?, readable: Bool, saved: [String], purpose: NamePurpose)
        -> (currentDisabled: Bool, manualDisabled: Bool, reason: String?) {
        let full = saved.count >= NetworkRules.maxWifi
        // The Location row already says why names can't be read.
        guard readable else { return (true, full, nil) }
        guard let current else { return (true, full, "Not on a Wi-Fi now") }
        switch purpose {
        case .profile:
            if !current.secured { return (true, full, "No password: this Wi-Fi can't get its own profile") }
            if saved.contains(current.name) { return (true, full, "\(current.name) already has a profile") }
        case .trust:
            if !current.pausable { return (true, full, "This Wi-Fi isn't secure enough") }
            if saved.contains(current.name) { return (true, full, "Already trusted") }
        }
        return (full, full, full ? "\(NetworkRules.maxWifi) Wi-Fi names is the most. Remove one to add another." : nil)
    }
}
