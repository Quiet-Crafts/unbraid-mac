import Foundation

/// App-owned scheduler for one Proton plan. Startup and sign-out are explicit entry points for later wiring.
actor ProtonRefresh {
    private static let periodic = Duration.seconds(1800)
    private static let initialRetry = Duration.seconds(30)

    private let store: ProtonSession
    private let auth: ProtonAuth
    private let changed: @Sendable (UUID) async -> Void
    private let sleep: @Sendable (Duration) async throws -> Void
    private var running: (account: UUID, task: Task<Void, Never>)?
    private var checking: (scope: ProtonSourceIdentity.Scope, task: Task<CheckedCatalogue, any Error>)?
    private var signingOut = false
    private var pending: Rotation?

    typealias CheckedCatalogue = (credential: ProtonAuth.Credential, listing: ProtonAuth.Catalogue)

    private struct Rotation {
        let account: UUID
        let previous: ProtonAuth.Credential
        let updated: ProtonAuth.Credential
    }

    init(store: ProtonSession, auth: ProtonAuth,
         changed: @escaping @Sendable (UUID) async -> Void = { _ in },
         sleep: @escaping @Sendable (Duration) async throws -> Void = { try await Task.sleep(for: $0) }) {
        self.store = store
        self.auth = auth
        self.sleep = sleep
        self.changed = changed
    }

    func start(for account: UUID, renewImmediately: Bool = true,
               check: (@Sendable (UUID) async -> Outcome)? = nil) {
        guard running == nil, !signingOut else { return }
        let task = Task { [weak self, sleep] in
            if !renewImmediately {
                do { try await sleep(Self.periodic) } catch { await self?.finished(); return }
            }
            var retry = Self.initialRetry
            while !Task.isCancelled {
                let delay: Duration
                let outcome: Outcome?
                if let check {
                    outcome = await check(account)
                } else {
                    outcome = await self?.attempt(for: account)
                }
                switch outcome {
                case .complete?:
                    delay = Self.periodic
                    retry = Self.initialRetry
                case .retry?:
                    delay = retry
                    retry = min(retry * 2, Self.periodic)
                case .stop?, nil:
                    await self?.finished()
                    return
                }
                do { try await sleep(delay) } catch { break }
            }
            await self?.finished()
        }
        running = (account, task)
    }

    private func finished() {
        running = nil
    }

    enum Outcome: Sendable { case complete, retry, stop }

    private func attempt(for account: UUID) async -> Outcome {
        guard !signingOut, !Task.isCancelled else { return .stop }
        do {
            if let pending, pending.account != account { return .stop }
            if pending == nil {
                guard let previous = try store.load(for: account) else { return .stop }
                // Sign-out cancels the loop but lets an exchange already on the wire settle.
                do {
                    let updated = try await Task { [auth] in
                        try await auth.renewStored(previous)
                    }.value
                    pending = Rotation(account: account, previous: previous, updated: updated)
                } catch ProtonAuth.Failure.sessionExpired, ProtonAuth.Failure.sessionEnded,
                        ProtonAuth.Failure.missingVPNScope, ProtonAuth.Failure.humanVerification {
                    try store.delete(for: account, matching: previous)
                    if !signingOut { await changed(account) }
                    return .stop
                }
            }
            if pending != nil { try await persistRotation(for: account) }
            if !signingOut { await changed(account) }
            return .complete
        } catch ProtonSession.Failure.wrongAccount, ProtonSession.Failure.changed, ProtonSession.Failure.invalidSession {
            if let pending { await revoke(pending.updated) }
            pending = nil
            return .stop
        } catch ProtonAuth.Failure.missingVPNScope, ProtonAuth.Failure.humanVerification {
            return .stop
        } catch {
            // If Keychain rejected a write after rotation, retry the write before another exchange.
            return .retry
        }
    }

    /// Android checks the saved session first and rotates only in response to an authenticated 401.
    func catalogue(for scope: ProtonSourceIdentity.Scope) async throws -> CheckedCatalogue {
        guard !signingOut else { throw Failure.signOutInProgress }
        if let checking {
            guard checking.scope == scope else { throw ProtonSession.Failure.changed }
            return try await checking.task.value
        }
        let task = Task { try await self.checkCatalogue(for: scope) }
        checking = (scope, task)
        defer { checking = nil }
        return try await task.value
    }

    private func checkCatalogue(for scope: ProtonSourceIdentity.Scope) async throws -> CheckedCatalogue {
        let account = scope.account
        // A failed Keychain write may leave Proton using the new token. Retry that write first.
        if pending != nil { try await persistRotation(for: account) }
        guard !signingOut, let saved = try store.load(for: account) else { throw ProtonAuth.Failure.sessionEnded }
        do {
            return (saved, try await auth.catalogueStored(saved, scope: scope))
        } catch ProtonAuth.Failure.sessionExpired {
            guard !signingOut, try store.load(for: account) == saved else {
                throw ProtonSession.Failure.changed
            }
            do {
                let renewed = try await auth.renewStored(saved)
                pending = Rotation(account: account, previous: saved, updated: renewed)
            } catch ProtonAuth.Failure.sessionExpired, ProtonAuth.Failure.sessionEnded,
                    ProtonAuth.Failure.missingVPNScope, ProtonAuth.Failure.humanVerification {
                try store.delete(for: account, matching: saved)
                throw ProtonAuth.Failure.sessionEnded
            }
            let renewed = try await persistRotation(for: account)
            guard !signingOut else { throw Failure.signOutInProgress }
            return (renewed, try await auth.catalogueStored(renewed, scope: scope))
        }
    }

    @discardableResult
    private func persistRotation(for account: UUID) async throws -> ProtonAuth.Credential {
        guard let pending, pending.account == account else { throw ProtonSession.Failure.wrongAccount }
        do {
            try store.replace(pending.previous, with: pending.updated, for: account)
        } catch ProtonSession.Failure.wrongAccount, ProtonSession.Failure.changed, ProtonSession.Failure.invalidSession {
            self.pending = nil
            await revoke(pending.updated)
            throw ProtonSession.Failure.changed
        }
        self.pending = nil
        return pending.updated
    }

    enum Failure: Error { case signOutInProgress }

    func signOut(for account: UUID, clearUnreadable: Bool = false) async throws {
        guard !signingOut else { throw Failure.signOutInProgress }
        if let running, running.account != account { throw ProtonSession.Failure.wrongAccount }
        if let checking, checking.scope.account != account { throw ProtonSession.Failure.wrongAccount }
        signingOut = true
        defer { signingOut = false }
        if let running {
            running.task.cancel()
            await running.task.value
        }
        if let checking { _ = try? await checking.task.value }
        let removed: ProtonAuth.Credential?
        do { removed = try store.delete(for: account) }
        catch ProtonSession.Failure.invalidSession where clearUnreadable {
            removed = try store.delete(clearing: account)
        } catch ProtonSession.Failure.wrongAccount where clearUnreadable {
            removed = try store.delete(clearing: account)
        }
        let rotation = pending.flatMap { $0.account == account ? $0 : nil }
        if rotation != nil { pending = nil }
        let credential = if let rotation, removed == nil || removed == rotation.previous {
            rotation.updated
        } else {
            removed
        }
        guard let credential else { return }
        // Local sign-out is final. A failed remote revoke leaves the token to expire.
        await revoke(credential)
    }

    private func revoke(_ credential: ProtonAuth.Credential) async {
        await Task { [auth] in
            try? await auth.revokeStored(credential)
        }.value
    }
}
