import Foundation

/// Proton's downloaded key works on every normal server. Secure Core and Tor need a plan feature and a different
/// route. Free keys work only on the catalogue's `free` entries. The port comes from gluetun, not Proton's pages;
/// 10.2.0.2 / 10.2.0.1 are the generated config's defaults (10.3.0.2 / 10.3.0.1 belong to a second tunnel).
nonisolated protocol ProtonPlan: KeyProvider {
    var free: Bool { get }
    /// gluetun's list: the bundled snapshot vouches for every key, the live copy only refreshes addresses.
    var catalogue: Catalog.Source { get }
    /// `vouchesRecorded(_:account:sourceSelectionEnabled:)` with this build's switch.
    func vouchesRecorded(_ link: Link, account: String?) -> Bool
}

nonisolated extension ProtonPlan {
    var id: String { free ? "proton-free" : "proton" }
    var listSource: String? { "protonvpn" }
    var name: String { free ? "Proton VPN Free" : "Proton VPN" }
    var fields: [Field] { [Field(key: "key", label: "WireGuard key or .conf", hint: "Paste the whole file, or the PrivateKey", file: true)] }
    var help: String {
        "Sign in at account.protonvpn.com → Downloads → WireGuard configuration. Name the config, pick any platform and server, then Create and Download. Paste the whole .conf (or just the PrivateKey value). " + (free
            ? "A Free plan's key works only on Proton's free servers (see protonvpn.com/free-vpn/server), so this list shows just those; with a paid plan choose Proton VPN."
            : "The same key works on every Proton server. A Free plan's key works only on Proton's free servers: choose Proton VPN Free for those.")
    }
    var configFacts: [String] { ["VPN Accelerator", "NetShield", "Moderate NAT", "NAT-PMP (Port Forwarding)"] }
    var configHelp: (String, String)? { ("Proton configs expire. Extend yours at account.protonvpn.com, Downloads", "https://account.protonvpn.com/downloads") }
    @concurrent func facts(_ account: String) async throws -> String? {
        guard let facts = try keyAccount(account).facts else { return "Not known" }
        let lines = configFacts.compactMap { key -> String? in
            guard let value = facts[key] else { return nil }
            if key == "NetShield" { return "NetShield " + (["0": "off", "1": "malware", "2": "malware, ads and trackers"][value] ?? value) }
            if key == "NAT-PMP (Port Forwarding)" { return "Port forwarding \(value)" }
            return "\(key) \(value)"
        }
        return lines.isEmpty ? "None in your config" : lines.joined(separator: " · ")
    }
    var defaultAddress: [String]? { ["10.2.0.2/32"] }
    var defaultDns: [String] { ["10.2.0.1"] }
    var defaultPort: Int { 51820 }

    @concurrent func entries(_ a: KeyAccount) async throws -> [Catalog.Entry] {
        try await catalogue.entries { filtered($0) }
    }

    var sourcePlan: ProtonSourceIdentity.Plan { free ? .free : .paid }
    var directory: ProtonDirectory { free ? .free : .paid }

    @concurrent func freshCountries(_ account: String) async throws -> (countries: [Country], live: Bool, published: Int64?, failed: Bool) {
        try await freshCountries(account, sourceSelectionEnabled: ProtonSetup.production)
    }

    @concurrent func freshCountries(_ account: String, sourceSelectionEnabled: Bool) async throws
    -> (countries: [Country], live: Bool, published: Int64?, failed: Bool) {
        let credentials = try keyAccount(account)
        let all = try await entries(credentials)
        let live = !all.isEmpty && !all.contains(where: \.bundled)
        if sourceSelectionEnabled, credentials.protonCatalogue == true { directory.refreshedOutside() }
        return (Catalog.countries(all), live, all.first?.published, all.contains(where: \.refreshFailed))
    }

    @concurrent func connect(_ loc: Location, _ account: String) async throws -> Link {
        try await connect(loc, account, sourceSelectionEnabled: ProtonSetup.production)
    }

    @concurrent func connect(_ loc: Location, _ account: String, sourceSelectionEnabled: Bool) async throws -> Link {
        let credentials = try keyAccount(account)
        guard sourceSelectionEnabled else {
            // A scoped file can arrive from a newer build even when this build has the picker switched off.
            guard loc.group == nil, !ProtonSourceIdentity.hasSavedChoice(loc) else { throw Self.reselect }
            return try await link(loc, credentials) { try await entries(credentials) }
        }
        let servers = try await sourceServers(loc, credentials, limit: 1, forLink: true)
        guard let server = servers.first else { throw Self.reselect }
        return .wg(server, WgPeer(name: server.name, privateKey: credentials.privateKey, address: credentials.address,
            publicKey: server.publicKey, presharedKey: credentials.presharedKey, endpoint: "\(server.ip):\(credentials.port)",
            allowedIps: ["0.0.0.0/0"], dns: credentials.dns, mtu: credentials.mtu))
    }

    @concurrent func servers(_ loc: Location, _ account: String, limit: Int) async throws -> [Server] {
        try await servers(loc, account, limit: limit, sourceSelectionEnabled: ProtonSetup.production)
    }

    @concurrent func servers(_ loc: Location, _ account: String, limit: Int, sourceSelectionEnabled: Bool) async throws -> [Server] {
        let credentials = try keyAccount(account)
        if sourceSelectionEnabled { return try await sourceServers(loc, credentials, limit: limit) }
        guard loc.group == nil, !ProtonSourceIdentity.hasSavedChoice(loc) else { throw Self.reselect }
        return Array(await usable(try await entries(credentials), loc).compactMap { try? Catalog.server($0) }
            .filter { trustsServer($0, credentials) }.prefix(limit))
    }

    private static var reselect: Unsupported {
        Unsupported("Use Change Location… to pick this Proton route's location again.")
    }

    private func sourceServers(_ loc: Location, _ account: KeyAccount, limit: Int, forLink: Bool = false) async throws -> [Server] {
        typealias Identity = ProtonSourceIdentity
        guard loc.provider == id else { throw Self.reselect }

        if loc.group == nil, !Identity.hasSavedChoice(loc) {
            if account.protonCatalogue == true {
                // Older Mac choices are revalidated against the exact bundled peers, even if a live list is open.
                let bundled = try catalogue.pinned().entries
                return Array(Identity.servers(filtered(bundled), at: loc).prefix(limit))
            }
            if forLink {
                // An imported-key account can also have an ID. Only a published list is ready for it.
                let listReady = account.protonSessionID.flatMap { directory.catalogue(for: $0) } != nil
                if let message = ProtonSourceText.bareRouteMessage(loc, listReady: listReady) {
                    throw Unsupported(message)
                }
                if listReady, Identity.hasSavedPlace(loc) {
                    throw Unsupported("This route was made by an older version. Open it, click Change Location and pick a location from Proton's list.")
                }
                throw catalogueDisabled(account)
            }
        }

        guard let choice = Identity.savedChoice(loc, account: account.protonSessionID) else { throw Self.reselect }
        switch choice.source {
        case .firstParty:
            guard let listing = directory.catalogue(for: choice.account) else {
                throw Unsupported("Sign in to Proton in Settings to use this server list.")
            }
            let servers = listing.servers(for: loc, limit: limit, forLink: forLink)
            if forLink, let server = servers.first, !directory.vouches(for: server) {
                throw Fail("Proton's server list changed. Try again.")
            }
            return servers
        case .thirdParty:
            guard account.protonCatalogue == true else {
                if forLink { throw catalogueDisabled(account) }
                throw Self.reselect
            }
            let revision = directory.outsideRevision
            let rows = try await entries(account)
            if forLink, directory.outsideRevision != revision { throw Fail("Proton's server list changed. Try again.") }
            return Identity.servers(rows, at: loc).prefix(limit).map { server in
                var server = server
                server.protonChoice = choice
                if forLink { server.protonListRevision = revision }
                return server
            }
        case .configured:
            // No directory can establish the peer from a WireGuard configuration.
            throw Self.reselect
        }
    }

    private func catalogueDisabled(_ account: KeyAccount) -> Unsupported {
        let hasProtonList = account.protonSessionID.flatMap { directory.catalogue(for: $0) } != nil
        let fallback: ProtonCatalogueImpact.Fallback = hasProtonList ? .protonsList : .wireGuardFile
        return Unsupported("The third-party Proton list is off. " + fallback.instruction)
    }

    func trusts(_ link: Link, _ account: String) -> Bool {
        trusts(link, account, sourceSelectionEnabled: ProtonSetup.production)
    }

    func trusts(_ link: Link, _ account: String, sourceSelectionEnabled: Bool) -> Bool {
        guard case .wg(let server, let peer, _, _) = link, let credentials = try? keyAccount(account),
              Catalog.Entry.publicIPv4(server.ip), peer.endpoint == "\(server.ip):\(credentials.port)",
              peer.publicKey == server.publicKey else { return false }
        if let choice = server.protonChoice {
            guard sourceSelectionEnabled, choice.plan == sourcePlan, choice.account == credentials.protonSessionID,
                  choice.group == choice.source.tag else { return false }
            switch choice.source {
            case .firstParty: return directory.vouches(for: server)
            case .thirdParty:
                return credentials.protonCatalogue == true && server.protonListRevision == directory.outsideRevision && snapshotKey(server)
            case .configured: return false
            }
        }
        guard server.protonListRevision == nil else { return false }
        if sourceSelectionEnabled {
            guard credentials.protonCatalogue == true, let snapshot = try? catalogue.pinned() else { return false }
            return filtered(snapshot.entries).contains {
                $0.serverName == server.name && Catalog.identity($0.hostname) == Catalog.identity(server.host) &&
                    $0.ips.contains(server.ip) && $0.wgpubkey == server.publicKey
            }
        }
        return snapshotKey(server)
    }

    /// Only the key the bundled snapshot lists for this host: gluetun's live list is a mutable third-party repository.
    func trustsServer(_ sv: Server, _ a: KeyAccount) -> Bool { snapshotKey(sv) }

    private func snapshotKey(_ sv: Server) -> Bool {
        guard let id = Catalog.identity(sv.host), let key = try? catalogue.pinned().keys[id] else { return false }
        return key == sv.publicKey
    }

    /// The compiler gets the picked link after account checks, but can independently check its source, place and peer.
    /// A runtime list revision is evidence only while the matching provider directory still publishes it.
    func vouches(_ link: Link, at location: Location) -> Bool {
        typealias Identity = ProtonSourceIdentity
        guard location.provider == id, case .wg(let server, let peer, _, _) = link,
              Catalog.Entry.publicIPv4(server.ip), peer.endpoint.hasPrefix("\(server.ip):"),
              peer.publicKey == server.publicKey else { return false }

        if let choice = server.protonChoice {
            guard Identity.savedChoice(location, account: choice.account) == choice else { return false }
            switch choice.source {
            case .firstParty:
                guard let listing = directory.catalogue(for: choice.account),
                      listing.revision == server.protonListRevision,
                      Identity.vouches(server, at: location, in: listing.authenticated.entries, exactAddress: true) else { return false }
                return directory.vouches(for: server)
            case .thirdParty:
                guard let snapshot = try? catalogue.pinned(),
                      Identity.vouches(server, at: location, in: filtered(snapshot.entries), exactAddress: false) else { return false }
                return server.protonListRevision == directory.outsideRevision
            case .configured:
                return false
            }
        }

        guard !Identity.hasSavedChoice(location), server.protonListRevision == nil,
              Identity.usable(selection: nil, accountSource: .thirdParty,
                              provenance: Identity.provenance(tag: location.group, savedOn: .mac)) == .usable,
              let snapshot = try? catalogue.pinned() else { return false }
        return Identity.vouches(server, at: location, in: filtered(snapshot.entries), exactAddress: true)
    }

    /// Without the account: a WireGuard tunnel to a public address, whose peer key is the one the snapshot lists.
    func vouches(_ link: Link) -> Bool {
        vouches(link, sourceSelectionEnabled: ProtonSetup.production)
    }

    func vouches(_ link: Link, sourceSelectionEnabled: Bool) -> Bool {
        guard case .wg(let sv, let peer, _, _) = link, Catalog.Entry.publicIPv4(sv.ip), peer.endpoint.hasPrefix("\(sv.ip):"),
              peer.publicKey == sv.publicKey else { return false }
        if let choice = sv.protonChoice {
            guard sourceSelectionEnabled, choice.plan == sourcePlan, choice.group == choice.source.tag else { return false }
            switch choice.source {
            case .firstParty: return directory.vouches(for: sv)
            case .thirdParty: return sv.protonListRevision == directory.outsideRevision && snapshotKey(sv)
            case .configured: return false
            }
        }
        return sv.protonListRevision == nil && snapshotKey(sv)
    }

    func vouchesRecorded(_ link: Link, account: String?) -> Bool {
        vouchesRecorded(link, account: account, sourceSelectionEnabled: ProtonSetup.production)
    }

    /// A tunnel an earlier run started, as a takeover reads it from the record ([account]: the one signed in now, nil
    /// while unknown). A list's revision lives only as long as the launch that loaded it, so after a relaunch a tunnel
    /// from Proton's own list is judged by what that list holds now; while the saved session's list is still loading it
    /// isn't judged yet, and the takeover keeps it running and tries again. One from gluetun's list by the bundled
    /// snapshot's key, while the account still uses that list. Everything else as `vouches` and `trusts`.
    func vouchesRecorded(_ link: Link, account: String?, sourceSelectionEnabled: Bool) -> Bool {
        guard case .wg(let sv, let peer, _, _) = link, let choice = sv.protonChoice else {
            return vouches(link, sourceSelectionEnabled: sourceSelectionEnabled)
                && (account.map { trusts(link, $0, sourceSelectionEnabled: sourceSelectionEnabled) } ?? true)
        }
        guard sourceSelectionEnabled, Catalog.Entry.publicIPv4(sv.ip), peer.endpoint.hasPrefix("\(sv.ip):"),
              peer.publicKey == sv.publicKey, choice.plan == sourcePlan, choice.group == choice.source.tag else { return false }
        var listOn: Bool?
        if let account {
            guard let credentials = try? keyAccount(account), peer.endpoint == "\(sv.ip):\(credentials.port)",
                  choice.account == credentials.protonSessionID else { return false }
            listOn = credentials.protonCatalogue == true
        }
        switch choice.source {
        case .firstParty: return directory.vouchesRecorded(sv)
        case .thirdParty: return listOn != false && snapshotListed(sv)
        case .configured: return false
        }
    }

    /// The bundled snapshot lists this server, by name, host and key, among this plan's servers (`filtered`): a Free
    /// route never keeps a server the snapshot now has as paid.
    private func snapshotListed(_ sv: Server) -> Bool {
        guard let snapshot = try? catalogue.pinned() else { return false }
        return filtered(snapshot.entries).contains {
            $0.serverName == sv.name && Catalog.identity($0.hostname) == Catalog.identity(sv.host) && $0.wgpubkey == sv.publicKey
        }
    }

    func filtered(_ all: [Catalog.Entry]) -> [Catalog.Entry] {
        all.filter {
            let n = $0.serverName ?? ""
            return ($0.free || !free) && !n.contains(/^(CH|IS|SE)-[A-Z]{2}#/) && !n.hasSuffix("-TOR")
        }
    }
}

/// Paid plans can also use the free servers.
nonisolated struct Proton: ProtonPlan {
    let free = false
    var catalogue = Catalog.Source.proton
}

/// Source and freshness checks for a Proton selection. These values carry no server trust or credentials.
nonisolated enum ProtonSourceIdentity {
    enum Platform: Equatable, Sendable { case mac, android }
    enum Plan: String, Codable, Hashable, Sendable { case free, paid }
    enum Source: String, Codable, Hashable, Sendable {
        case configured = "protonConfigured"
        case firstParty = "protonDirect"
        case thirdParty = "protonCatalogue"

        var tag: String { rawValue }
    }

    /// The account is an opaque local ID. Session credentials and list freshness are separate from the favourite.
    struct Saved: Codable, Hashable, Sendable {
        var group: String?
        let source: Source
        let plan: Plan
        let account: UUID
    }

    static func plan(for provider: String) -> Plan? {
        switch provider {
        case "proton": return .paid
        case "proton-free": return .free
        default: return nil
        }
    }

    static func hasSavedChoice(_ location: Location) -> Bool {
        location.protonChoice != nil || location.pinned?.protonChoice != nil || location.pinned?.protonListRevision != nil
    }

    static func hasSavedPlace(_ location: Location) -> Bool {
        location.country != nil || location.countryCode != nil || location.countryId != nil ||
            location.city != nil || location.cityId != nil || location.region != nil || location.pinned != nil
    }

    static func savedChoice(_ location: Location, account: UUID?) -> Saved? {
        guard let choice = location.protonChoice, let group = choice.group, group == location.group,
              group == choice.source.tag, choice.plan == plan(for: location.provider), choice.account == account,
              location.pinned.map({ $0.protonChoice == choice && $0.protonListRevision == nil }) ?? true else { return nil }
        return choice
    }

    /// A named pin must still be listed under its saved host and name. An address or a display name alone cannot
    /// establish that a peer is the saved one.
    static func servers(_ entries: [Catalog.Entry], at location: Location) -> [Server] {
        guard let pin = location.pinned else {
            return Catalog.pick(entries, location).compactMap { try? Catalog.server($0) }
        }
        guard let host = Catalog.identity(pin.host) else { return [] }
        let matching = entries.lazy.filter { Catalog.identity($0.hostname) == host && $0.serverName == pin.name }.prefix(2)
        guard matching.count == 1, let row = matching.first, let server = try? Catalog.server(row) else { return [] }
        return [server]
    }

    static func vouches(_ server: Server, at location: Location, in entries: [Catalog.Entry], exactAddress: Bool) -> Bool {
        guard let host = Catalog.identity(server.host) else { return false }
        let rows = entries.lazy.filter { Catalog.identity($0.hostname) == host && $0.serverName == server.name }
        if let pin = location.pinned {
            guard Catalog.identity(pin.host) == host, pin.name == server.name, rows.prefix(2).count == 1 else { return false }
        }
        return rows.contains { row in
            guard row.wgpubkey == server.publicKey, !exactAddress || row.ipv4 == server.ip else { return false }
            if location.pinned != nil { return true }
            return (location.country.map { $0 == row.place } ?? location.countryCode.map { $0 == Catalog.code(row.place) } ?? true) &&
                (location.region == nil || location.region == row.city)
        }
    }

    enum Provenance: Equatable, Sendable {
        case legacyMacSnapshot
        case legacyAndroidUntagged
        case explicit(Source)
    }

    /// An absent tag retains its platform's history. A configured favourite is an explicit provenance,
    /// and never inferred from an unmarked route or a restored pin.
    static func provenance(tag: String?, savedOn platform: Platform) -> Provenance? {
        guard let tag else { return platform == .mac ? .legacyMacSnapshot : .legacyAndroidUntagged }
        return Source(rawValue: tag).map(Provenance.explicit)
    }

    /// Opaque incarnations assigned by the evidence owner. Replacing an account or source needs a new identity.
    struct Scope: Hashable, Sendable {
        let account: UUID
        let plan: Plan
        let source: Source
        let sourceIncarnation: UUID
    }

    struct Selection: Hashable, Sendable {
        let scope: Scope
        let group: UUID
        let place: UUID

        init?(scope: Scope, provenance: Provenance?, group: UUID?, place: UUID) {
            guard provenance == .explicit(scope.source), let group else { return nil }
            self.scope = scope
            self.group = group
            self.place = place
        }
    }

    enum BlockReason: Equatable, Sendable {
        case unknownAccountSource
        case unknownProvenance
        case sourceMismatch
        case missingSelection
        case legacyAndroidUntagged
        case providerPlanMismatch
        case unverifiedSelection
    }

    enum Usability: Equatable, Sendable {
        case usable
        case blockedUntilReselected(BlockReason)
    }

    /// Compare the source evidence for a route, a Via entry or a restored choice. Supply the selected source
    /// independently of the candidate. A usable choice still needs the ordinary server trust and freshness checks.
    static func usable(selection: Selection?, accountSource: Source?, provenance: Provenance?) -> Usability {
        guard let accountSource else { return .blockedUntilReselected(.unknownAccountSource) }
        guard let provenance else { return .blockedUntilReselected(.unknownProvenance) }

        switch provenance {
        case .explicit(let source):
            guard source == accountSource else { return .blockedUntilReselected(.sourceMismatch) }
            guard let selection else { return .blockedUntilReselected(.missingSelection) }
            guard selection.scope.source == source else { return .blockedUntilReselected(.sourceMismatch) }
            return .usable
        case .legacyMacSnapshot:
            // Old Mac choices used the bundled Gluetun snapshot and carry no grouped selection.
            guard accountSource == .thirdParty, selection == nil else { return .blockedUntilReselected(.sourceMismatch) }
            return .usable
        case .legacyAndroidUntagged:
            return .blockedUntilReselected(.legacyAndroidUntagged)
        }
    }

    /// Check the saved location of a route, its Via entry, or a restored choice.
    /// The caller must pass the `Selection` that belongs to this `Location`. Untagged Mac locations use
    /// the bundled catalogue and have no grouped selection. Obtain the account source and current freshness
    /// independently of the saved choice. Server trust is checked separately.
    static func usable(location: Location, selection: Selection?, accountSource: Source?,
                       current: Freshness?, listing: Listing?) -> Usability {
        let provenance = provenance(tag: location.group, savedOn: .mac)
        let decision = usable(selection: selection, accountSource: accountSource, provenance: provenance)
        guard decision == .usable else { return decision }
        guard let selection else {
            // Only a legacy Mac snapshot can pass the source check without a selection.
            guard location.provider == "proton" || location.provider == "proton-free" else {
                return .blockedUntilReselected(.providerPlanMismatch)
            }
            return .usable
        }
        let provider = selection.scope.plan == .free ? "proton-free" : "proton"
        guard location.provider == provider else { return .blockedUntilReselected(.providerPlanMismatch) }
        guard revalidate(selection, current: current, listing: listing) != nil else {
            return .blockedUntilReselected(.unverifiedSelection)
        }
        return .usable
    }

    struct Freshness: Hashable, Sendable {
        let scope: Scope
        let session: UUID
        let listRevision: UUID
    }

    struct Listing: Sendable {
        let freshness: Freshness
        let choices: [Selection]
    }

    struct CacheIdentity: Hashable, Sendable {
        let selection: Selection
        let freshness: Freshness

        fileprivate init(selection: Selection, freshness: Freshness) {
            self.selection = selection
            self.freshness = freshness
        }
    }

    /// A caller must supply independently current freshness. A cached listing cannot establish its own currency.
    /// Refreshing a list or replacing a session changes this cache identity without changing the saved selection.
    static func revalidate(_ selection: Selection, current: Freshness?, listing: Listing?) -> CacheIdentity? {
        guard let current, let listing, listing.freshness == current, selection.scope == current.scope else { return nil }
        let matches = listing.choices.lazy.filter { $0 == selection }.prefix(2)
        guard matches.count == 1 else { return nil }
        return CacheIdentity(selection: selection, freshness: current)
    }
}

/// The account's permission to use the third-party (Gluetun) server list, saved in its Keychain account blob
/// (`KeyAccount.protonCatalogue`, Android `KeyProvider.kt:43-44`). A missing flag reads off. The upgrade saves it
/// explicitly for an existing account, and a later choice replaces it for that same account.
nonisolated enum ProtonCatalogueFlag {
    /// Saved, or nothing saved at all. The Mac needs the third state: every account in the field today predates the flag
    /// and keeps the list it has been using, while a new sign-in must start with the list off.
    enum State: Equatable, Sendable { case on, off, unset }

    /// The flag as saved: `unset` for an account blob written before the flag. Throws for a blob that is no account.
    static func state(_ blob: String) throws -> State {
        guard let saved = try account(blob).protonCatalogue else { return .unset }
        return saved ? .on : .off
    }

    /// Whether this account picks its Proton servers from Gluetun's list. Only an explicit yes turns it on: a missing
    /// flag, a signed-out account (no blob) and a blob that can't be read are all off (Android's `usesCatalogue`).
    static func enabled(_ blob: String) -> Bool { (try? state(blob)) == .on }

    /// Like Android's replaceAccount/withCatalogue pair: only replace the account the user saw.
    static func replacement(_ blob: String, expecting fingerprint: String, on: Bool) throws -> String? {
        guard Running.fingerprint(blob) == fingerprint else { throw Fail("The Proton account changed") }
        var credentials = try account(blob)
        guard credentials.protonCatalogue != on else { return nil }
        credentials.protonCatalogue = on
        return try encode(credentials)
    }

    /// The upgrade rule: a Proton account that predates the flag keeps the third-party list it has been using, written
    /// once and explicitly. Returns the blob to save, or nil when there is nothing to write: an account that already
    /// carries a choice keeps it, and another provider's blob is not ours. Throws rather than answering with a blob it
    /// could not read, so a caller can never rewrite an account from half of one.
    static func upgraded(_ blob: String, provider: String) throws -> String? {
        guard provider == "proton" || provider == "proton-free" else { return nil }
        var credentials = try account(blob)
        guard credentials.protonCatalogue == nil else { return nil }
        credentials.protonCatalogue = true
        return try encode(credentials)
    }

    static func prepare(_ blob: String, existing: Bool) throws -> String? {
        var credentials = try account(blob)
        guard credentials.protonSessionID == nil || credentials.protonCatalogue == nil else { return nil }
        if credentials.protonSessionID == nil { credentials.protonSessionID = UUID() }
        if credentials.protonCatalogue == nil { credentials.protonCatalogue = existing }
        return try encode(credentials)
    }

    private static func account(_ blob: String) throws -> KeyAccount { try Proton().keyAccount(blob) }

    /// `JSON.encode` answers with an empty string when it fails, which would wipe the account this is writing back.
    private static func encode(_ account: KeyAccount) throws -> String {
        do { return String(decoding: try JSONEncoder().encode(account), as: UTF8.self) }
        catch { throw Fail("Couldn't save this account's server list setting") }
    }
}

/// What will need a new location or a working Via entry when consent is withdrawn.
nonisolated struct ProtonCatalogueImpact: Equatable {
    enum Fallback: Equatable {
        case protonsList, wireGuardFile

        var instruction: String {
            switch self {
            case .protonsList:
                "Use Change Location… to pick a location from Proton's list, or turn the third-party list back on."
            case .wireGuardFile:
                "Use your Proton WireGuard file as your own server, or turn the third-party list back on."
            }
        }
    }

    struct NamedRoute: Equatable {
        let id: String
        let name: String
    }

    struct ViaUser: Equatable {
        let id: String
        let name: String
        let entry: String
    }

    private(set) var routes: [NamedRoute] = []
    private(set) var viaUsers: [ViaUser] = []
    let fallback: Fallback

    init(saved: Setup, running: Setup?, provider: String, account: UUID?, hasProtonList: Bool) {
        fallback = hasProtonList ? .protonsList : .wireGuardFile
        guard ProtonSourceIdentity.plan(for: provider) != nil else { return }
        for setup in [saved, running].compactMap({ $0 }) {
            let entries = setup.routes.filter { route in
                let loc = route.loc
                guard !route.imported, loc.provider == provider else { return false }
                // Untagged Mac routes were picked from the snapshot. An explicit choice must still be scoped.
                if loc.group == nil, !ProtonSourceIdentity.hasSavedChoice(loc) { return true }
                return ProtonSourceIdentity.savedChoice(loc, account: account)?.source == .thirdParty
            }
            for entry in entries where !routes.contains(where: { $0.id == entry.id }) {
                routes.append(NamedRoute(id: entry.id, name: setup.label(entry.id)))
            }
            let ids = Set(entries.map(\.id))
            for route in setup.activeRoutes {
                guard let entry = route.via, ids.contains(entry), setup.viaProblem(route) == nil,
                      !viaUsers.contains(where: { $0.id == route.id && $0.entry == entry }) else { continue }
                viaUsers.append(ViaUser(id: route.id, name: setup.label(route.id), entry: entry))
            }
        }
    }
}
