import Foundation
import Synchronization

/// A provider's in-memory view of the directory returned by an authorized Proton session.
nonisolated struct ProtonCatalogue: Sendable {
    let authenticated: ProtonAuth.Catalogue
    let initialLocation: Location
    let revision = UUID()

    var countries: [Country] { Catalog.countries(authenticated.entries) }

    func vouches(for server: Server) -> Bool {
        authenticated.entries.contains {
            $0.wgpubkey == server.publicKey && $0.ipv4 == server.ip &&
                Catalog.identity($0.hostname) == Catalog.identity(server.host) && $0.serverName == server.name
        }
    }

    func servers(for location: Location, limit: Int, forLink: Bool = false) -> [Server] {
        let scope = authenticated.scope
        guard let choice = ProtonSourceIdentity.savedChoice(location, account: scope.account),
              choice.source == .firstParty, choice.source == scope.source, choice.plan == scope.plan else { return [] }
        return ProtonSourceIdentity.servers(authenticated.entries, at: location).prefix(limit).map { server in
            var server = server
            server.protonChoice = choice
            if forLink { server.protonListRevision = revision }
            return server
        }
    }

    init(authenticated: ProtonAuth.Catalogue, provider: String) {
        self.authenticated = authenticated
        self.initialLocation = Location(provider: provider, group: ProtonSourceIdentity.Source.firstParty.tag)
    }
}

nonisolated extension ProtonPlan {
    /// The provider determines whether to request Free or paid filtering. The session supplies the actual tier ceiling.
    func firstPartyCatalogue(session: borrowing ProtonAuth.Session, account: UUID,
                             sourceIncarnation: UUID) async throws -> ProtonCatalogue {
        let scope = ProtonSourceIdentity.Scope(
            account: account, plan: free ? .free : .paid, source: .firstParty, sourceIncarnation: sourceIncarnation
        )
        let authenticated = try await session.catalogue(scope: scope)
        return ProtonCatalogue(authenticated: authenticated, provider: id)
    }
}


/// The most recent authenticated directory for each plan. No tokens or disk cache live here.
nonisolated final class ProtonDirectory: Sendable {
    static let paid = ProtonDirectory()
    static let free = ProtonDirectory()

    private struct State {
        var current: ProtonCatalogue?
        /// Accounts whose saved session this launch is loading the list for (`ProtonSetup.start`), since when.
        var loading: [UUID: ContinuousClock.Instant] = [:]
    }

    private let state = Mutex(State())
    private let outside = Mutex(UUID())

    /// How long a list still loading keeps a tunnel an earlier launch picked from it running unjudged (`vouchesRecorded`):
    /// past it, a takeover that still fails revokes it as before.
    static let loadingGrace: Duration = .seconds(15 * 60)

    var outsideRevision: UUID { outside.withLock { $0 } }

    func refreshedOutside() { outside.withLock { $0 = UUID() } }

    func catalogue(for account: UUID) -> ProtonCatalogue? {
        state.withLock { $0.current?.authenticated.scope.account == account ? $0.current : nil }
    }

    func vouches(for server: Server) -> Bool {
        state.withLock { state in
            guard let choice = server.protonChoice, let listing = state.current,
                  choice.account == listing.authenticated.scope.account, choice.plan == listing.authenticated.scope.plan,
                  choice.source == listing.authenticated.scope.source, choice.group == choice.source.tag,
                  server.protonListRevision == listing.revision else { return false }
            return listing.vouches(for: server)
        }
    }

    func publish(_ catalogue: ProtonCatalogue) {
        state.withLock {
            $0.current = catalogue
            $0.loading[catalogue.authenticated.scope.account] = nil
        }
    }

    func clear(for account: UUID) {
        state.withLock {
            if $0.current?.authenticated.scope.account == account { $0.current = nil }
            $0.loading[account] = nil
        }
    }

    /// The saved session's list is loading this launch: until it is published, Proton refuses it (`settled`) or the
    /// session ends, a tunnel an earlier launch picked from it can't be judged.
    func expect(_ account: UUID, at now: ContinuousClock.Instant = .now) {
        state.withLock { if $0.loading[account] == nil { $0.loading[account] = now } }
    }

    /// Proton answered for good without a list (refused it, or the session can't be used): nothing loads any more.
    func settled(_ account: UUID) { state.withLock { $0.loading[account] = nil } }

    /// `vouches(for:)` for a server an earlier launch picked: by what the list holds now, whatever revision it was picked
    /// from; true while this account's list is still loading (`expect`, at most `loadingGrace`), false otherwise.
    func vouchesRecorded(_ server: Server, now: ContinuousClock.Instant = .now) -> Bool {
        guard let choice = server.protonChoice, choice.group == choice.source.tag else { return false }
        return state.withLock { state in
            if let listing = state.current, listing.authenticated.scope.account == choice.account {
                let scope = listing.authenticated.scope
                return choice.plan == scope.plan && choice.source == scope.source && listing.vouches(for: server)
            }
            guard let since = state.loading[choice.account] else { return false }
            return now - since < Self.loadingGrace
        }
    }

    #if UNBRAID_TESTS
    /// As at a launch: no list published, none loading.
    func forgetForTests() { state.withLock { $0 = State() } }
    #endif
}
