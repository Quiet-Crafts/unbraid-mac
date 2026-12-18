/// Text for the third-party (Gluetun) Proton server list switch. The caller owns the value and,
/// with it, the default: nothing here reads or writes a saved setting.
nonisolated struct ProtonThirdPartyListText {
    static let sectionTitle = "Server list"
    /// The Mac's own label. Android calls the same switch "Use third-party
    /// server list" (SettingsScreen.kt:580, SignInScreen.kt:288).
    static let titleText = "Gluetun's list (third party)"
    /// Android SettingsScreen.kt:580, the caption while the third-party list is in use.
    static let onText = "From Gluetun · turning this off may block routes that use it"
    /// Android SettingsScreen.kt:580, the caption while Proton's own list is in use.
    static let offText = "Pick Proton servers with one WireGuard key"
    /// Android SignInScreen.kt:131. Layout B keeps this on screen instead of inside the alert a tap opens, so it
    /// never depends on the value.
    static let trustText = "unbraid will trust Gluetun for Proton server addresses and public keys. "
        + "A wrong entry could send your traffic through a VPN server that Proton doesn't operate."
    static let turnOffTitle = "Turn off Gluetun's server list?"
    static let turnOffButton = "Turn Off"
    static let cancelButton = "Cancel"

    let useThirdParty: Bool

    var title: String { Self.titleText }
    var detail: String { useThirdParty ? Self.onText : Self.offText }
    var trust: String { Self.trustText }

    struct ReadOnlyRow {
        let title: String
        let caption: String
    }

    /// The release gate short-circuits the lookup for Proton controls.
    static func readOnlyRow(protonAvailable: @autoclosure () -> Bool, published: String?,
                            productionEnabled: Bool = ProtonSetup.production) -> ReadOnlyRow? {
        guard !productionEnabled || !protonAvailable() else { return nil }
        return ReadOnlyRow(title: sectionTitle,
                           caption: "From gluetun's public list" + (published.map { ", published \($0)" } ?? ""))
    }

    static func confirmationMessage(turningOn: Bool, impact: ProtonCatalogueImpact) -> String? {
        guard !turningOn else { return nil }
        let viaIDs = Set(impact.viaUsers.map(\.id))
        var names = impact.routes.filter { !viaIDs.contains($0.id) }.map(\.name)
        for user in impact.viaUsers {
            if let entry = impact.routes.first(where: { $0.id == user.entry }) {
                names.append("\(user.name) (via \(entry.name))")
            } else {
                names.append(user.name)
            }
        }
        guard let last = names.last else { return nil }
        if names.count == 1 {
            return "\(last) will stop working. Your apps will stay assigned to this route."
        }
        let leading = names.dropLast().joined(separator: ", ")
        let conjunction = names.count == 2 ? " and " : ", and "
        return "\(leading)\(conjunction)\(last) will stop working. Your apps will stay assigned to their routes."
    }
}
