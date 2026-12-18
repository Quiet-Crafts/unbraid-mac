/// Design H5PickerA. The picker supplies its browsing source and the lists enabled for the account.
nonisolated struct ProtonSourceText {
    struct BrowseAction {
        let title: String
        let source: ProtonSourceIdentity.Source
    }

    let source: ProtonSourceIdentity.Source
    let plan: ProtonSourceIdentity.Plan
    let enabledLists: Set<ProtonSourceIdentity.Source>

    static let signInToChooseLocation = "Sign in to Proton to choose a location."

    var title: String {
        switch source {
        case .firstParty:
            return plan == .free ? "Proton's server list · Free plan" : "Proton's server list · Plus plan"
        case .configured:
            return "Configured server"
        case .thirdParty:
            return "Gluetun's server list"
        }
    }

    var browseAction: BrowseAction? {
        guard enabledLists.contains(.firstParty), enabledLists.contains(.thirdParty) else { return nil }
        switch source {
        case .firstParty:
            return BrowseAction(title: "Browse Gluetun's List Instead", source: .thirdParty)
        case .thirdParty:
            return BrowseAction(title: "Browse Proton's List Instead", source: .firstParty)
        case .configured:
            return nil
        }
    }

    func favourites(_ saved: [Location]) -> (locations: [Location], hint: String?) {
        guard enabledLists.contains(source) else { return ([], nil) }
        let visible = saved.filter { (ProtonSetup.savedSource($0) ?? .thirdParty) == source }
        if source == .firstParty, visible.isEmpty, enabledLists.contains(.thirdParty),
           saved.contains(where: { ProtonSetup.savedSource($0) == nil }) {
            return (visible, "Your earlier favourites are on Gluetun's list.")
        }
        return (visible, nil)
    }

    func canSelect(_ location: Location) -> Bool {
        guard enabledLists.contains(source), ProtonSourceIdentity.plan(for: location.provider) != nil else { return false }
        if ProtonSetup.savedSource(location) == source { return true }
        // The bundled list revalidates legacy pins by host and name. The picker cannot stamp them with a source.
        return source == .thirdParty && location.pinned != nil && location.group == nil &&
            !ProtonSourceIdentity.hasSavedChoice(location)
    }

    static func bareRouteMessage(_ location: Location, listReady: Bool) -> String? {
        guard ProtonSourceIdentity.plan(for: location.provider) != nil,
              location.group == nil, !ProtonSourceIdentity.hasSavedChoice(location),
              !ProtonSourceIdentity.hasSavedPlace(location) else { return nil }
        return listReady ? "Choose this route's location." : signInToChooseLocation
    }

    /// Design H5StaleA. The caller supplies the same saved choice and independently current
    /// evidence as it would for H-4b.
    static func routeWarning(location: Location, selection: ProtonSourceIdentity.Selection?,
                             accountSource: ProtonSourceIdentity.Source?, current: ProtonSourceIdentity.Freshness?,
                             listing: ProtonSourceIdentity.Listing?, listReady: Bool = false) -> String? {
        switch location.provider {
        case "proton", "proton-free": break
        default: return nil
        }
        if let bare = bareRouteMessage(location, listReady: listReady) { return bare }
        let usability = ProtonSourceIdentity.usable(location: location, selection: selection, accountSource: accountSource,
                                                     current: current, listing: listing)
        guard case .blockedUntilReselected = usability else { return nil }
        if ProtonSourceIdentity.hasSavedPlace(location),
           ProtonSourceIdentity.provenance(tag: location.group, savedOn: .mac) == .legacyMacSnapshot {
            return "This route was made by an older version. Use Change Location… to pick its location again."
        }
        return "Use Change Location… to pick this route's location again."
    }
}
