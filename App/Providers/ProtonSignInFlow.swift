import Foundation
import Observation

/// Owns one sheet's transient fields and exchange. ProtonAuth owns the pending session and retries.
@MainActor
@Observable
final class ProtonSignInFlow: CustomReflectable {
    enum State: Equatable {
        case entry, signIn, code(ProtonAuth.CodeIssue?), error(ProtonAuth.Failure), human, ended, signed
    }

    typealias Authorize = (inout ProtonAuth.Session) async throws -> Void

    private let auth: ProtonAuth
    private let authorize: Authorize?
    private var exchange: Task<Void, Never>?
    private var awaitingCode: CheckedContinuation<String, any Error>?
    @ObservationIgnored private var awaitingClose: CheckedContinuation<Void, Never>?

    private(set) var state: State = .entry
    var username = ""
    var password = ""
    private(set) var code = ""

    nonisolated var customMirror: Mirror { Mirror(self, children: [:]) }

    init(auth: ProtonAuth, authorize: Authorize? = nil, sessionEnded: Bool = false) {
        self.auth = auth
        self.authorize = authorize
        if sessionEnded { state = .ended }
    }

    var isWorking: Bool { exchange != nil }

    var canSignIn: Bool {
        state == .signIn && !isWorking &&
            !username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && !password.isEmpty
    }

    var isAwaitingCode: Bool { awaitingCode != nil }
    var canVerify: Bool { awaitingCode != nil && code.utf8.count == 6 }

    func start() {
        guard state == .entry, !isWorking else { return }
        state = .signIn
    }

    func backToForm() {
        guard !isWorking else { return }
        switch state {
        case .error, .human, .ended: state = .signIn
        default: break
        }
    }

    func submitPassword() {
        guard canSignIn else { return }
        let name = username
        var secret = Array(password.utf8)
        password = ""
        exchange = Task {
            defer { exchange = nil }
            do {
                try await auth.withSession(username: name, password: &secret, code: { issue in
                    try await self.nextCode(issue)
                }) { session in
                    if let authorize {
                        do { try await authorize(&session) }
                        catch {
                            try? await session.revokeAfterAbandoning()
                            throw error
                        }
                        username = ""
                        state = .signed
                    } else {
                        username = ""
                        state = .signed
                        await withCheckedContinuation { awaitingClose = $0 }
                        try? await session.end()
                    }
                }
            } catch {
                guard !Task.isCancelled else { return }
                password = ""
                code = ""
                showFailure(error)
            }
        }
    }

    func setCode(_ input: String) {
        guard awaitingCode != nil else { return }
        let digits = input.utf8.lazy.filter { (48...57).contains($0) }.prefix(6)
        code = String(decoding: digits, as: UTF8.self)
    }

    func submitCode() {
        guard canVerify, let reply = awaitingCode else { return }
        let digits = code
        code = ""
        awaitingCode = nil
        state = .code(nil)
        reply.resume(returning: digits)
    }

    func dismiss() {
        if let close = awaitingClose {
            awaitingClose = nil
            close.resume()
        } else if state != .entry {
            exchange?.cancel()
        }
        let reply = awaitingCode
        awaitingCode = nil
        reply?.resume(throwing: CancellationError())
        username = ""
        password = ""
        code = ""
        state = .entry
    }

    private func nextCode(_ issue: ProtonAuth.CodeIssue?) async throws -> String {
        try Task.checkCancellation()
        username = ""
        state = .code(issue)
        return try await withCheckedThrowingContinuation { awaitingCode = $0 }
    }

    private func showFailure(_ error: any Error) {
        let failure = error as? ProtonAuth.Failure ?? .transportFailed
        switch (failure, state) {
        case (.humanVerification, _): state = .human
        case (.sessionEnded, _), (.sessionExpired, _), (.httpStatus(401), .code): state = .ended
        default: state = .error(failure)
        }
    }
}

/// Binds a server-list session to an already imported WireGuard account.
@MainActor
@Observable
final class ProtonSetup {
    nonisolated static let production = true

    enum Status: Equatable { case idle, loading, ready, unavailable, ended, disconnecting }

    static let paid = live(plan: Proton(), directory: .paid)
    static let free = live(plan: ProtonFree(), directory: .free)

    private static func live(plan: any ProtonPlan, directory: ProtonDirectory) -> ProtonSetup {
        let auth = ProtonAuth(transport: ProtonAuth.urlSessionTransport(), proof: ProtonProof.live)
        return ProtonSetup(enabled: production, plan: plan, auth: auth,
                           store: .keychain(for: plan.sourcePlan), directory: directory)
    }

    let enabled: Bool
    let directory: ProtonDirectory
    private let plan: any ProtonPlan
    private let auth: ProtonAuth
    private let store: ProtonSession
    private(set) var status: Status = .idle
    private(set) var catalogue: ProtonCatalogue?
    private var active: UUID?
    @ObservationIgnored private var choiceAccount: UUID?
    /// Made active while the keychain didn't answer: no session seen yet, so none ended if the slot turns out empty.
    @ObservationIgnored private var unconfirmed: UUID?
    @ObservationIgnored private var signInToken = UUID()
    @ObservationIgnored private lazy var refresh = ProtonRefresh(store: store, auth: auth)

    init(enabled: Bool, plan: any ProtonPlan, auth: ProtonAuth, store: ProtonSession, directory: ProtonDirectory) {
        self.enabled = enabled
        self.plan = plan
        self.auth = auth
        self.store = store
        self.directory = directory
    }

    func signIn(for account: UUID, stillCurrent: @escaping () -> Bool) -> ProtonSignInFlow? {
        guard enabled, status == .idle || status == .ended else { return nil }
        choiceAccount = account
        let token = UUID()
        signInToken = token
        return ProtonSignInFlow(auth: auth, authorize: { [weak self] session in
            guard let self, self.signInToken == token, stillCurrent() else { throw CancellationError() }
            let catalogue = try await plan.firstPartyCatalogue(session: session, account: account, sourceIncarnation: token)
            try Task.checkCancellation()
            guard self.signInToken == token, stillCurrent() else { throw CancellationError() }
            guard !catalogue.countries.isEmpty else { throw ProtonAuth.Failure.catalogueRefused }
            try session.save(to: store, for: account)
            active = account
            publish(catalogue)
            Task { [weak self] in
                guard let self, self.active == account, self.status == .ready else { return }
                await self.startChecks(for: account, immediately: false)
            }
        }, sessionEnded: status == .ended)
    }

    func start(for account: UUID) {
        guard enabled else { return }
        choiceAccount = account
        guard status != .disconnecting, active != account else { return }
        do {
            guard try store.load(for: account) != nil else {
                // Another account's slot that didn't answer is no state of this one's (its checks stop at their next wake).
                if status == .unavailable { status = .idle; active = nil; unconfirmed = nil }
                return
            }
            unconfirmed = nil
            active = account
            status = .loading
            directory.expect(account)
            Task { [weak self] in
                guard let self, self.active == account, self.status == .loading else { return }
                await self.startChecks(for: account, immediately: true)
            }
        } catch {
            status = .unavailable
            // Let the disconnect action clear an unreadable or orphaned slot. A keychain that didn't answer this time
            // (locked, say) may still: the checks try again, as after any list that couldn't load, and a tunnel an
            // earlier launch picked from this list keeps its wait meanwhile (bounded by its grace).
            guard case .unavailable = error as? ProtonSession.Failure else { return }
            unconfirmed = account
            active = account
            directory.expect(account)
            Task { [weak self] in
                guard let self, self.active == account, self.status == .unavailable else { return }
                await self.startChecks(for: account, immediately: true)
            }
        }
    }

    private func startChecks(for account: UUID, immediately: Bool) async {
        await refresh.start(for: account, renewImmediately: immediately, check: { [weak self] account in
            await self?.check(for: account) ?? .stop
        })
    }

    private func check(for account: UUID) async -> ProtonRefresh.Outcome {
        guard active == account, status != .disconnecting else { return .stop }
        await reload(for: account)
        guard active == account, status != .disconnecting else { return .stop }
        return status == .unavailable ? .retry : .complete
    }

    func reload(for account: UUID) async {
        guard enabled, active == account, status != .disconnecting else { return }
        let request = signInToken
        // The slot answered with a session: one that ends from now on did end.
        if unconfirmed == account, (try? store.load(for: account)) != nil { unconfirmed = nil }
        do {
            let scope = ProtonSourceIdentity.Scope(account: account, plan: plan.sourcePlan, source: .firstParty,
                sourceIncarnation: directory.catalogue(for: account)?.authenticated.scope.sourceIncarnation ?? signInToken)
            let (credential, listing) = try await refresh.catalogue(for: scope)
            guard !Task.isCancelled, active == account, signInToken == request,
                  try store.load(for: account) == credential else { return }
            guard !listing.entries.isEmpty else { throw ProtonAuth.Failure.catalogueRefused }
            publish(ProtonCatalogue(authenticated: listing, provider: plan.id))
        } catch {
            guard !Task.isCancelled, active == account, signInToken == request else { return }
            if (try? store.load(for: account)) == nil, (error as? ProtonAuth.Failure) == .sessionEnded {
                directory.clear(for: account)
                catalogue = nil
                active = nil
                status = unconfirmed == account ? .idle : .ended
                unconfirmed = nil
            } else if let failure = error as? ProtonSession.Failure, failure == .wrongAccount || failure == .invalidSession {
                // The slot answered with no usable session (another account's, or damaged): nothing to try again; the
                // disconnect action clears it.
                directory.settled(account)
                active = nil
                status = .unavailable
            } else {
                // Only a list that can't be reached right now may still come: Proton's own answer without one ends the
                // wait of a tunnel an earlier launch picked from it (`ProtonDirectory.vouchesRecorded`).
                if !Self.mayStillLoad(error) { directory.settled(account) }
                status = .unavailable
            }
        }
    }

    /// The network, a rate limit, a server error or a keychain that didn't answer: the list may still load on a later check.
    nonisolated static func mayStillLoad(_ error: any Error) -> Bool {
        if case .unavailable = error as? ProtonSession.Failure { return true }
        switch error as? ProtonAuth.Failure {
        case .transportFailed, .rateLimited: return true
        case .httpStatus(let code): return code >= 500
        case nil: return error is URLError
        default: return false
        }
    }

    /// Forget the account used for new choices when the imported account is removed.
    func clearChoiceAccount() {
        choiceAccount = nil
    }

    func disconnect(for account: UUID) async throws {
        guard enabled, status != .disconnecting else { return }
        signInToken = UUID()
        active = nil
        directory.clear(for: account)
        catalogue = nil
        status = .disconnecting
        do {
            try await refresh.signOut(for: account, clearUnreadable: true)
            status = .idle
        } catch {
            status = .unavailable
            throw error
        }
    }

    private func publish(_ catalogue: ProtonCatalogue) {
        unconfirmed = nil
        directory.publish(catalogue)
        self.catalogue = catalogue
        status = .ready
    }

    func sourceText(thirdParty: Bool, browsing: ProtonSourceIdentity.Source? = nil) -> ProtonSourceText? {
        guard enabled else { return nil }
        var lists: Set<ProtonSourceIdentity.Source> = []
        if active != nil { lists.insert(.firstParty) }
        if thirdParty { lists.insert(.thirdParty) }
        guard let source = browsing.flatMap({ lists.contains($0) ? $0 : nil })
                ?? (lists.contains(.firstParty) ? .firstParty : lists.first) else { return nil }
        let shownPlan: ProtonSourceIdentity.Plan = catalogue?.authenticated.maxTier == 0 ? .free : plan.sourcePlan
        return ProtonSourceText(source: source, plan: shownPlan, enabledLists: lists)
    }

    #if UNBRAID_TESTS
    @TaskLocal static var pickerTestSetup: ProtonSetup?
    #endif

    static func location(_ location: Location, source: ProtonSourceIdentity.Source?) -> Location {
        #if UNBRAID_TESTS
        if let setup = pickerTestSetup, setup.enabled, setup.plan.id == location.provider {
            return self.location(location, source: source, account: setup.choiceAccount)
        }
        #endif
        let account: UUID?
        if production, source != nil {
            switch ProtonSourceIdentity.plan(for: location.provider) {
            case .paid: account = paid.choiceAccount
            case .free: account = free.choiceAccount
            case nil: account = nil
            }
        } else {
            account = nil
        }
        return self.location(location, source: source, account: account)
    }

    nonisolated static func location(_ location: Location, source: ProtonSourceIdentity.Source?, account: UUID?) -> Location {
        guard let source, let plan = ProtonSourceIdentity.plan(for: location.provider) else { return location }
        var location = location
        if let saved = location.protonChoice {
            // The picker can clear a group while building its row. Restore it only from the saved evidence.
            if location.group == nil { location.group = saved.group }
            return location
        }
        // The server list supplies pin scope when a server is picked. Opening another list cannot stamp a saved pin.
        guard location.pinned == nil else { return location }
        let group = source == .configured && account == nil ? nil : source.tag
        location.group = group
        location.proto = nil
        if let account, let group {
            location.protonChoice = .init(group: group, source: source, plan: plan, account: account)
        }
        return location
    }

    nonisolated static func savedSource(_ location: Location) -> ProtonSourceIdentity.Source? {
        if production {
            return ProtonSourceIdentity.savedChoice(location, account: location.protonChoice?.account)?.source
        }
        return location.group.flatMap(ProtonSourceIdentity.Source.init(rawValue:))
    }
}
