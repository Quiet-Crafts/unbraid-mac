import CryptoKit
import Darwin
import Foundation
import Security
import Synchronization

/// Identifies one successful native engine start, including a reload of identical config bytes.
nonisolated struct InstallStamp: Equatable, Sendable {
    let processSession: UUID
    let starts: UInt64
}

nonisolated protocol InstallStampService {
    func startOrReload(_ config: String) throws
    func stop() throws
}

/// Keep one recorder for the life of the extension process and access it on the provider's serial work queue.
nonisolated final class InstallStampRecorder {
    private let processSession = UUID()
    private var starts: UInt64 = 0

    /// Proof of native start success. The provider separately checks that the run is usable before exposing it.
    private(set) var current: InstallStamp?

    func startOrReload(_ config: String, on service: some InstallStampService) throws {
        current = nil
        try service.startOrReload(config)
        starts += 1
        current = InstallStamp(processSession: processSession, starts: starts)
    }

    func stop(on service: some InstallStampService) throws {
        current = nil
        try service.stop()
    }
}

/// Configurations the app hands the extension over its code-signed XPC channel, each for one start or reload. A start's
/// options aren't authenticated (`scutil --nc start` and SCNetworkConnectionStart pass any dictionary), so all they can
/// carry is the token of a staged configuration: unpredictable, used once, gone within a minute, and kept apart from the
/// XPC connection that staged it (the app closes that as soon as it has the answer).
/// A Tailscale reset is authorised the same way: a token for one purpose is never good for another.
nonisolated final class Staging: Sendable {
    enum Purpose: Sendable { case run, reset }

    struct Entry: Sendable {
        /// ConfigVet's checked copy: what the engine runs (empty for a reset).
        let config: String
        /// The tailnet's search domain for the tunnel's resolver ("" for none; nil: the VPN profile's, as older apps
        /// set it), checked by `Staging.search`.
        let search: String?
        /// Whether it becomes the sealed copy that Connect on Demand starts.
        let persist: Bool
        /// The setup stamp it was built from (`SetupStamp`), sealed with it; nil from an app older than stamps.
        var setup: String? = nil
        /// Only for rules that let a browser out (`LetOut`): ConfigVet's checked copy of the same rules without that.
        var back: String? = nil
        /// The user whose app staged it.
        let uid: uid_t
        let revision: String
        let purpose: Purpose
        fileprivate let expires: ContinuousClock.Instant
    }

    struct TrialTicket: Equatable, Sendable {
        let session: UUID
        fileprivate let id: UUID
    }

    /// The provider's live, authorized predecessor, read on its serial work queue.
    struct TrialBasis: Equatable, Sendable {
        let session: UUID
        let uid: uid_t
        let install: InstallStamp
        let publication: SealedPolicy.PublicationRecord.ID

        fileprivate init(session: UUID, uid: uid_t, install: InstallStamp, publication: SealedPolicy.PublicationRecord.ID) {
            self.session = session
            self.uid = uid
            self.install = install
            self.publication = publication
        }

        #if UNBRAID_TESTS
        static func testing(session: UUID, uid: uid_t, install: InstallStamp, publication: SealedPolicy.PublicationRecord.ID)
            -> Self {
            Self(session: session, uid: uid, install: install, publication: publication)
        }
        #endif
    }

    struct TrialRun: Equatable, Sendable {
        let ticket: TrialTicket
        let stamp: InstallStamp

        fileprivate init(ticket: TrialTicket, stamp: InstallStamp) {
            self.ticket = ticket
            self.stamp = stamp
        }

        #if UNBRAID_TESTS
        static func testing(ticket: TrialTicket, stamp: InstallStamp) -> Self {
            Self(ticket: ticket, stamp: stamp)
        }
        #endif
    }

    struct TrialSwapFailure: LocalizedError {
        let install: any Error
        let restore: any Error

        var errorDescription: String? { "The Disguise trial could not start, and the previous setup could not be restored." }
    }

    /// The refused native install may still be running. Reconcile this exact run on the provider's work queue.
    struct TrialSwapNeedsReconciliation: LocalizedError {
        let run: TrialRun
        let restoreError: (any Error)?

        var errorDescription: String? { "The running setup must be checked after the Disguise trial swap." }
    }

    enum TrialEnd: Sendable {
        case signOut(uid_t)
        case watchdog(TrialTicket)
    }

    private struct Trial {
        enum Phase: Equatable {
            case staged(String), taken, swapping, installed(InstallStamp)
        }

        let ticket: TrialTicket
        let predecessor: TrialBasis
        let entry: Entry
        var phase: Phase
        var cancelled = false

        func matches(_ running: TrialRun?, authorized: SealedPolicy.PublicationRecord.ID?) -> Bool {
            guard let running, running.ticket == ticket else { return false }
            return phase == .installed(running.stamp) && authorized == predecessor.publication
        }
    }

    static let shared = Staging()
    static let lifetime = Duration.seconds(60)
    /// Starts and reloads are serialised in the app: a few pending ones per user and purpose are plenty, and memory stays
    /// bounded. A user's new one pushes out only that user's oldest, never another user's.
    static let capacity = 4

    private struct State {
        var entries: [String: Entry] = [:]
        var trial: Trial?
        /// Counts each user's sign-outs and resets: a configuration checked before one is never kept after it.
        var epochs: [uid_t: Int] = [:]
    }
    private let state = Mutex(State())
    private let now: @Sendable () -> ContinuousClock.Instant

    init(now: @escaping @Sendable () -> ContinuousClock.Instant = { ContinuousClock.now }) { self.now = now }

    /// Taken before checking [uid]'s configuration, and handed to `stage`.
    func epoch(for uid: uid_t) -> Int { state.withLock { $0.epochs[uid, default: 0] } }

    /// Keeps a checked configuration; returns its token and revision. The oldest pending one of the same user and purpose
    /// makes room. Refused if that user signed out or reset after `epoch`.
    func stage(_ config: String, search: String? = nil, persist: Bool, setup: String? = nil, back: String? = nil, uid: uid_t, epoch: Int, for purpose: Purpose = .run) throws -> (token: String, revision: String) {
        let token = try Self.token(), revision = Self.revision(config, search: search), t = now()
        try state.withLock { s in
            guard s.epochs[uid, default: 0] == epoch else { throw Fail("Reset while checking the configuration") }
            s.entries = s.entries.filter { $0.value.expires > t }
            let mine = s.entries.filter { $0.value.uid == uid && $0.value.purpose == purpose }
            for old in mine.sorted(by: { $0.value.expires < $1.value.expires }).prefix(max(0, mine.count - Self.capacity + 1)) { s.entries[old.key] = nil }
            s.entries[token] = Entry(config: config, search: search, persist: persist, setup: setup, back: back, uid: uid, revision: revision, purpose: purpose, expires: t + Self.lifetime)
        }
        return (token, revision)
    }

    /// The entry for `token`, removed: a token works once, for its purpose only, and never after it expired.
    func take(_ token: String, for purpose: Purpose = .run) -> Entry? {
        let t = now()
        return state.withLock { s in
            if s.trial?.phase == .staged(token) {
                s.trial = nil
                return nil
            }
            guard let e = s.entries.removeValue(forKey: token) else { return nil }
            return e.expires > t && e.purpose == purpose ? e : nil
        }
    }

    /// Stage only against a verified predecessor. The extension has one live engine and can hold one trial.
    func stageTrial(_ config: String, search: String? = nil, replacing predecessor: TrialBasis, epoch: Int)
        throws -> (token: String, ticket: TrialTicket)?
    {
        let token = try Self.token()
        let ticket = TrialTicket(session: predecessor.session, id: UUID())
        let entry = Entry(config: config, search: search, persist: false, uid: predecessor.uid,
                          revision: Self.revision(config, search: search), purpose: .run, expires: now() + Self.lifetime)
        return state.withLock { s in
            guard s.epochs[predecessor.uid, default: 0] == epoch else { return nil }
            // Whatever session asks: a swapping or running trial keeps its restoration authority (a stale basis
            // from another session must not overwrite it).
            if let trial = s.trial {
                switch trial.phase {
                case .swapping: return nil
                case let .installed(stamp):
                    // Replacing a running trial would lose its restoration authority. A newer native start supersedes it.
                    guard predecessor.install.processSession == stamp.processSession,
                          predecessor.install.starts > stamp.starts else { return nil }
                case .staged, .taken: break
                }
            }
            s.trial = Trial(ticket: ticket, predecessor: predecessor, entry: entry, phase: .staged(token))
            return (token, ticket)
        }
    }

    /// Spend the token here. Release the checked config only at the separately guarded swap.
    func takeTrial(_ token: String, ticket: TrialTicket, current: TrialBasis?) -> Bool {
        state.withLock { s in
            guard let trial = s.trial, trial.phase == .staged(token) else { return false }
            guard trial.ticket == ticket, trial.predecessor == current, trial.entry.expires > now() else {
                s.trial = nil
                return false
            }
            s.trial?.phase = .taken
            return true
        }
    }

    /// Call on the provider's work queue just before swapping, with a freshly read predecessor.
    func beginTrialSwap(_ ticket: TrialTicket, current: TrialBasis?) -> Entry? {
        state.withLock { s in
            guard let trial = s.trial, trial.ticket == ticket, trial.phase == .taken else { return nil }
            guard trial.predecessor == current, trial.entry.expires > now() else {
                s.trial = nil
                return nil
            }
            s.trial?.phase = .swapping
            return trial.entry
        }
    }

    /// Report only the usable native result of this swap. Even a cancelled install can still need restoration.
    func finishTrialSwap(_ ticket: TrialTicket, installed: InstallStamp?) -> TrialRun? {
        finishTrialSwap(ticket, installed: installed, keepUnconfirmed: false)
    }

    private func finishTrialSwap(_ ticket: TrialTicket, installed: InstallStamp?, keepUnconfirmed: Bool) -> TrialRun? {
        state.withLock { s in
            guard let trial = s.trial, trial.ticket == ticket, trial.phase == .swapping else { return nil }
            let previous = trial.predecessor.install
            guard let installed, installed.processSession == previous.processSession,
                  installed.starts > previous.starts, installed.starts - previous.starts == 1 else {
                if !keepUnconfirmed { s.trial = nil }
                return nil
            }
            s.trial?.phase = .installed(installed)
            return TrialRun(ticket: ticket, stamp: installed)
        }
    }

    /// Runs on the provider's serial queue. A native swap may tear down the predecessor before throwing.
    /// Restore it before returning the failure, as long as its publication still authorizes restoration.
    func swapTrial(_ ticket: TrialTicket, current: TrialBasis?, authorized: () -> SealedPolicy.PublicationRecord.ID?,
                   install: (Entry) throws -> InstallStamp, restore: (TrialBasis) throws -> Void) throws -> TrialRun? {
        guard let current, authorized() == current.publication,
              let entry = beginTrialSwap(ticket, current: current) else { return nil }
        func restoreUnconfirmedSwapIfAuthorized(refused: TrialRun? = nil) throws -> Bool {
            // Keep the claim while calling back into the engine so no new trial can replace it.
            guard state.withLock({ $0.trial?.ticket == ticket && $0.trial?.phase == .swapping }) else { return false }
            var restored = false
            defer {
                state.withLock { s in
                    guard s.trial?.ticket == ticket, s.trial?.phase == .swapping else { return }
                    if let refused, !restored {
                        s.trial?.phase = .installed(refused.stamp)
                        s.trial?.cancelled = true
                    } else {
                        s.trial = nil
                    }
                }
            }
            guard authorized() == current.publication else { return false }
            try restore(current)
            restored = true
            return true
        }
        let installed: InstallStamp
        do {
            installed = try install(entry)
        } catch let installError {
            do {
                _ = try restoreUnconfirmedSwapIfAuthorized()
            } catch {
                throw TrialSwapFailure(install: installError, restore: error)
            }
            throw installError
        }
        // The provider returns the predecessor's exact stamp for a no-op. Any other refused stamp
        // can mean the candidate is already running even though it cannot qualify for checks.
        guard let run = finishTrialSwap(ticket, installed: installed, keepUnconfirmed: installed != current.install) else {
            guard installed != current.install else { return nil }
            let refused = TrialRun(ticket: ticket, stamp: installed)
            do {
                if try restoreUnconfirmedSwapIfAuthorized(refused: refused) { return nil }
            } catch {
                throw TrialSwapNeedsReconciliation(run: refused, restoreError: error)
            }
            throw TrialSwapNeedsReconciliation(run: refused, restoreError: nil)
        }
        let publication = authorized()
        if mayCheckTrial(ticket, running: run, authorized: publication) { return run }
        if let predecessor = takeTrialRestoration(ticket, running: run, authorized: publication) {
            try restore(predecessor)
        }
        return nil
    }

    func cancelTrial(_ ticket: TrialTicket) {
        state.withLock { s in
            guard let trial = s.trial, trial.ticket == ticket else { return }
            Self.cancel(trial, in: &s)
        }
    }

    /// The invalidation of an app connection has authority over its own session only.
    /// A returned ticket can be used to claim restoration on the provider's work queue.
    func cancelTrial(ownedBy session: UUID) -> TrialTicket? {
        state.withLock { s in
            guard let trial = s.trial, trial.ticket.session == session else { return nil }
            Self.cancel(trial, in: &s)
            return s.trial?.ticket
        }
    }

    private static func cancel(_ trial: Trial, in state: inout State) {
        switch trial.phase {
        case .staged, .taken: state.trial = nil
        case .swapping, .installed: state.trial?.cancelled = true
        }
    }

    /// Wait once per installed trial, independently of probe replies. On wake call endTrial on
    /// the provider's serial queue.
    func waitForTrialExpiry(_ ticket: TrialTicket,
                            sleepUntil: @Sendable (ContinuousClock.Instant) async throws -> Void = {
                                try await ContinuousClock().sleep(until: $0)
                            }) async throws -> Bool {
        guard let deadline = state.withLock({ s -> ContinuousClock.Instant? in
            guard let trial = s.trial, trial.ticket == ticket, case .installed = trial.phase else { return nil }
            return trial.entry.expires
        }) else { return false }
        if now() < deadline { try await sleepUntil(deadline) }
        try Task.checkCancellation()
        return state.withLock { s in s.trial?.ticket == ticket && now() >= deadline }
    }

    /// Also used before accepting a check's result. Pass the live run and independently verified publication from the
    /// provider's work queue. Use nil if either is no longer eligible.
    func mayCheckTrial(_ ticket: TrialTicket, running: TrialRun?, authorized: SealedPolicy.PublicationRecord.ID?) -> Bool {
        state.withLock { s in
            guard let trial = s.trial, trial.ticket == ticket else { return false }
            return !trial.cancelled && trial.entry.expires > now() && trial.matches(running, authorized: authorized)
        }
    }

    /// Claim once on the work queue immediately before restoring the verified predecessor.
    func takeTrialRestoration(_ ticket: TrialTicket, running: TrialRun?, authorized: SealedPolicy.PublicationRecord.ID?)
        -> TrialBasis?
    {
        state.withLock { s in
            guard let trial = s.trial, trial.ticket == ticket, trial.cancelled || trial.entry.expires <= now(),
                  trial.matches(running, authorized: authorized) else { return nil }
            s.trial = nil
            return trial.predecessor
        }
    }

    /// Run on the provider's serial queue. Read live evidence and restore under the same pinned
    /// publication lock. The restore callback must be synchronous and must not enter another gate or use XPC.
    /// Sign-out calls this before withdrawing the predecessor. Retry a busy gate with fresh evidence.
    /// If there is no authorized restoration or the gate is lost, the caller must reconcile before acting.
    func endTrial(_ reason: TrialEnd, lockDirectory: URL, lockIdentity: SharedLockIdentity, owner: uid_t,
                  running: () -> TrialRun?, authorized: () -> SealedPolicy.PublicationRecord.ID?,
                  restore: (TrialBasis) throws -> Void) throws -> SharedGateOutcome<Bool> {
        let ticket: TrialTicket?
        switch reason {
        case .signOut(let uid): ticket = clearTrialWork(uid: uid)
        case .watchdog(let expired): ticket = expired
        }
        let file = lockDirectory.appending(path: PublicationLock.name)
        let mode: mode_t = 0o600 // PublicationLock's owner-only sidecar.
        let result: SharedGateOutcome<Result<Bool, any Error>> = SharedGate.run(
            file: file, identity: lockIdentity, ownerUID: owner, mode: mode, writable: false
        ) { _ in
            guard let ticket else { return .success(false) }
            let liveRun = running(), publication = authorized()
            guard SharedGate.current(file: file, identity: lockIdentity, ownerUID: owner, mode: mode),
                  let predecessor = takeTrialRestoration(ticket, running: liveRun, authorized: publication)
            else { return .success(false) }
            return Result {
                try restore(predecessor)
                return true
            }
        }
        switch result {
        case .entered(let restored): return .entered(try restored.get())
        case .busy: return .busy
        case .unavailable: return .unavailable
        case .lost: return .lost
        }
    }

    /// Drops pending work and invalidates checks for this user. An in-flight or installed trial keeps
    /// its cancellation claim so the provider can restore it while the predecessor is still authorized.
    func clear(uid: uid_t) {
        _ = clearTrialWork(uid: uid)
    }

    private func clearTrialWork(uid: uid_t) -> TrialTicket? {
        state.withLock { s in
            s.entries = s.entries.filter { $0.value.uid != uid }
            s.epochs[uid, default: 0] += 1
            guard let trial = s.trial, trial.predecessor.uid == uid else { return nil }
            Self.cancel(trial, in: &s)
            return s.trial?.ticket
        }
    }

    /// The one thing a start's options may name. Anything else they carry (a configuration, a persist flag) is ignored.
    static func token(in options: [String: Any]?) -> String? { options?["token"] as? String }

    /// Which configuration runs or is sealed, without naming its contents. A search domain given with it is part of it.
    static func revision(_ config: String, search: String? = nil) -> String {
        SHA256.hash(data: Data((search.map { config + "\nsearch " + $0 } ?? config).utf8)).map { String(format: "%02x", $0) }.joined()
    }

    /// Whether the extension takes [domain] as the tunnel resolver's search domain: a tailnet's domain in canonical form
    /// (lowercase letters, digits and inner hyphens, at least two labels of at most 63, 253 in all, not a public suffix of
    /// the usual country form). The app hands over nothing else (normalised by its compiler, then checked here): short
    /// names would otherwise be looked up under a domain nobody chose.
    static func isSearchDomain(_ domain: String) -> Bool {
        let labels = domain.split(separator: ".", omittingEmptySubsequences: false)
        return domain.utf8.count <= 253 && labels.count >= 2 && domain != "ts.net"
            && labels.allSatisfy { $0.utf8.count <= 63 && $0.wholeMatch(of: /[a-z0-9]([a-z0-9-]*[a-z0-9])?/) != nil }
            && domain.wholeMatch(of: /(co|com|net|org|gov|edu|ac|or|ne|go)\.[a-z]{2}/) == nil
    }

    private static func token() throws -> String {
        var bytes = [UInt8](repeating: 0, count: 32)
        // A failing system RNG must not yield a guessable token: no token at all then.
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else { throw Fail("No random bytes") }
        return bytes.map { String(format: "%02x", $0) }.joined()
    }
}

/// The extension's answers about what it runs, read the same way on both sides.
nonisolated enum EngineAck {
    /// Reload replies: applied (and sealed, if asked), or applied but not sealed. Anything else is an error's text.
    static let done = Data([0])
    static let unsealed = Data([1])

    enum Outcome: Equatable {
        /// The engine runs the requested configuration. `durable`: an unattended start would run it too (when it was
        /// to be sealed), or would at least run a sealed copy (when it wasn't, as for a pause).
        case runs(durable: Bool)
        /// Something else runs, such as the sealed copy after the request's token expired.
        case other
    }

    static func outcome(running: String?, durable: String?, revision: String, persist: Bool) -> Outcome {
        guard running == revision else { return .other }
        return .runs(durable: persist ? durable == revision : durable != nil)
    }
}

/// A call into the engine that must not hold the caller for long: cut off with `cancel` once `seconds` have passed. Nil
/// then, whatever the call returned: it may still take effect.
nonisolated enum Deadline {
    static func run(_ seconds: Double, cancel: @escaping @Sendable () -> Void, _ call: () -> Bool) -> Bool? {
        let fired = Fired()
        let cutOff = DispatchWorkItem {
            fired.set()
            cancel()
        }
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + seconds, execute: cutOff)
        let result = call()
        cutOff.cancel()
        return fired.value ? nil : result
    }

    private final class Fired: @unchecked Sendable {
        private let lock = NSLock()
        private var fired = false
        func set() { lock.withLock { fired = true } }
        var value: Bool { lock.withLock { fired } }
    }
}

/// Starts DNS work from the engine queue, keeping only the latest pending request for a status stream.
/// The synchronous Libbox read cannot be cancelled. Release the slot after five seconds so a later status can
/// start another read, and discard the expired result if it comes back.
nonisolated final class TailscaleDNSRead: Sendable {
    typealias Prepare = @Sendable () -> (@Sendable () -> String?)?
    typealias Deliver = @Sendable (_ report: String?, _ current: () -> Bool) -> Void

    private struct Request {
        let generation: UInt64
        let prepare: Prepare
        let deliver: Deliver
        let mayRetry: Bool
    }

    private struct State {
        enum Slot: Equatable { case idle, scheduled, reading(UInt64) }
        var generation: UInt64 = 0
        var pending: Request?
        var slot = Slot.idle
        var lastStart: DispatchTime?
    }

    private let state = Mutex(State())
    private let work: DispatchQueue
    private let reader: DispatchQueue
    private let timeout: DispatchTimeInterval
    private let now: @Sendable () -> DispatchTime

    init(work: DispatchQueue, reader: DispatchQueue = .global(qos: .utility), timeout: DispatchTimeInterval = .seconds(5),
         now: @escaping @Sendable () -> DispatchTime = { .now() }) {
        self.work = work
        self.reader = reader
        self.timeout = timeout
        self.now = now
    }

    func submit(_ backendState: String, prepare: @escaping Prepare, deliver: @escaping Deliver) {
        guard backendState == "Running" else { cancel(); return }
        let start = state.withLock {
            $0.generation &+= 1
            $0.pending = Request(generation: $0.generation, prepare: prepare, deliver: deliver, mayRetry: true)
            guard $0.slot == .idle else { return false }
            $0.slot = .scheduled
            return true
        }
        if start { work.async { self.startNext() } }
    }

    func cancel() {
        state.withLock {
            $0.generation &+= 1
            $0.pending = nil
        }
    }

    /// Reads start at least `timeout` apart (five seconds in the extension): every Running status asks, the latest
    /// request waits its turn. A stalled read's deadline is also the earliest next start.
    private var spacing: DispatchTimeInterval { timeout }

    private func startNext() {
        let t = now()
        let wait: DispatchTime? = state.withLock { state in
            guard state.pending != nil, let last = state.lastStart, t < last + spacing else { return nil }
            state.slot = .scheduled
            return last + spacing
        }
        if let wait {
            work.asyncAfter(deadline: wait) { [weak self] in self?.startNext() }
            return
        }
        let request = state.withLock { state in
            let pending = state.pending
            state.pending = nil
            state.slot = pending.map { .reading($0.generation) } ?? .idle
            if pending != nil { state.lastStart = t }
            return pending
        }
        guard let request else { return }
        guard let read = request.prepare() else {
            work.async { self.startNext() }
            return
        }
        let deadline = now() + timeout
        let current: @Sendable () -> Bool = {
            self.state.withLock { $0.generation == request.generation && $0.slot == .reading(request.generation) }
                && self.now() < deadline
        }
        work.asyncAfter(deadline: deadline) { [weak self, generation = request.generation] in
            self?.finish(generation)
        }
        reader.async {
            let report = current() ? read() : nil
            self.work.async {
                self.finish(request.generation) {
                    guard current() else { return }
                    request.deliver(report, current)
                    // Libbox returns this exact JSON when it cannot read the live DNS settings.
                    guard request.mayRetry, report == #"{"available":false}"# else { return }
                    self.state.withLock { state in
                        guard state.generation == request.generation else { return }
                        // A fresh generation keeps the first read's deadline from ending the retry.
                        state.generation &+= 1
                        state.pending = Request(generation: state.generation, prepare: request.prepare,
                                                deliver: request.deliver, mayRetry: false)
                    }
                }
            }
        }
    }

    /// Timeout and completion both run on work. Only the holder can advance the slot.
    private func finish(_ generation: UInt64, deliver: () -> Void = {}) {
        guard state.withLock({ $0.slot == .reading(generation) }) else { return }
        deliver()
        startNext()
    }
}

/// The extension runs once for the Mac and serves every user's copy of unbraid: each user's app sees and changes only the
/// engine it started, and only its own Tailscale identity.
nonisolated enum Ownership {
    static let otherUser = "unbraid is connected for another user on this Mac."

    /// Staging (a start, or a reload of the running engine): anyone while nothing runs, otherwise its owner only.
    static func mayStage(_ uid: uid_t, running owner: uid_t?) -> Bool { owner == nil || owner == uid }

    /// Statistics, Tailscale status and changes, and tests through the engine: the running engine's owner only.
    static func mayUse(_ uid: uid_t, running owner: uid_t?) -> Bool { owner == uid }

    /// What `uid` is told about the engine and the sealed copy: revisions of its own only (another user's would show when
    /// they change setup, and their sealed copy is no reason to turn Connect on Demand on here), and "foreign" while the
    /// engine runs for someone else. "startable" whenever there is a sealed copy an unattended start runs, whoever's: with
    /// none of this user's, Connect on Demand still isn't left with nothing to start, so it isn't turned off for them.
    /// [fallback]: the engine runs, and the sealed copy is, the credential-free fallback (`PacketTunnelProvider.sealFallback`):
    /// told as "fallback-running" and "fallback-durable" to every user, whoever's it is: nothing of an account, and another
    /// user must know that what Connect on Demand starts (the Mac's) is no VPN, and that it is nothing to keep it on for.
    static func revisions(_ uid: uid_t, running: (revision: String?, owner: uid_t)?, sealed: (revision: String, owner: uid_t)?,
                          fallback: (running: Bool, sealed: Bool) = (false, false)) -> [String: String] {
        var out: [String: String] = [:]
        if let running, running.owner == uid { out["running"] = running.revision }
        if fallback.running, running?.revision != nil { out["fallback-running"] = "1" }
        if let sealed, sealed.owner == uid { out["durable"] = sealed.revision }
        if fallback.sealed, sealed != nil { out["fallback-durable"] = "1" }
        if sealed != nil { out["startable"] = "1" }
        if !mayStage(uid, running: running?.owner) { out["foreign"] = "1" }
        return out
    }

    /// Whether a drop of `uid`'s sealed copy, asked for while the app knew [expected] as its sealing (`sealing`, or "none"),
    /// still applies to the copy there now ([current], nil when none could be `uid`'s): not once it was sealed again, also
    /// with the same content, so a request that arrives or runs late never drops a copy made after it. Only proof of a
    /// sealing since counts: an id read now that differs from one read then, or one where there was none (no copy that
    /// could be theirs, or one sealed before ids were kept: "unknown"; ids are never removed). An id that couldn't be read
    /// (`unreadableSealing`) or isn't one, then or now, proves nothing, and the drop stands: a signed-out account's copy
    /// never stays for want of it (a newer copy may go with it then, which costs Connect on Demand until the next seal,
    /// never credentials).
    static func forgetStands(expected: String, current: String?) -> Bool {
        guard let current, let now = UUID(uuidString: current) else { return true }
        if expected == "none" || expected == "unknown" { return false }
        guard let then = UUID(uuidString: expected) else { return true }
        return now == then
    }

    static let unreadableSealing = "unreadable"

    /// What names one sealing of the copy to [uid] ("seal" in `revisions`): its sealing's random id, told only when the
    /// copy may be theirs ([seal]: theirs, ownerless, or unreadable now); "unknown" for one sealed before ids were kept
    /// (every sealing since writes its id before the copy, so no newer copy is ever without one); `unreadableSealing`
    /// when its id exists but can't be read ([unreadable]).
    static func sealing(_ uid: uid_t, seal: Seal, id: String?, unreadable: Bool = false) -> String? {
        switch seal {
        case .none: return nil
        case .owner(let o) where o != uid: return nil
        default: return unreadable ? unreadableSealing : id ?? "unknown"
        }
    }

    /// Who the sealed copy belongs to.
    enum Seal: Equatable {
        case none, legacy, unreadable
        case owner(uid_t)
    }

    /// What becomes of the sealed copy when a user signs out or resets (Tailscale included: the copy may hold its key).
    enum SealStep: Equatable {
        case keep
        /// It can't be read now, so whose it is can't be told: it stays, but is never started as this user's (their app
        /// sealing a new one lifts that).
        case suppress
        case drop
    }

    /// What a Tailscale reset by `uid` may remove besides what `forget` does to the sealed copy.
    enum Reset: Equatable {
        /// Another user's engine runs: only `uid`'s own identity, which isn't in use.
        case ownIdentity
        /// Stop the engine (it is `uid`'s, if any) and remove its state.
        case everything
    }

    /// What `uid` does to the sealed copy after signing out of an account it may hold; nil when the copy is someone
    /// else's: theirs to keep. Whose engine runs doesn't matter: nothing done here touches another user's copy or
    /// engine, and a copy of this user's must go even while someone else is connected.
    /// [dropPending]: an earlier drop of this very copy failed (no sealing since): it still goes, also once it can't be
    /// read, rather than being set aside as one whose owner can't be told.
    static func forget(_ uid: uid_t, seal: Seal, dropPending: Bool = false) -> SealStep? {
        if dropPending, seal == .unreadable { return .drop }
        return switch seal {
        case .none: .keep
        case .owner(let o): o == uid ? .drop : nil
        // Nobody can start one an older version sealed: removed rather than left holding credentials.
        case .legacy: .drop
        // Perhaps another user's: never deleted on someone else's behalf, nor kept from starting as theirs.
        case .unreadable: .suppress
        }
    }

    /// What a sign-out's drop answers once [step] was tried ([applied]: it went through). "ok" only when that is done: the
    /// copy removed (a drop), left as it is (none there), or one that can't be read now kept from starting as theirs (a
    /// suppress). A drop that failed and could only be set aside ([suppressed]: never started as theirs) is still owed:
    /// "suppressed", so the app asks again until the file is gone (an ownerless one an older version sealed is never
    /// reclaimed otherwise). "failed" when not even that was done.
    static func forgetResult(step: SealStep, applied: Bool, suppressed: Bool) -> String {
        if applied { return "ok" }
        return step == .drop && suppressed ? "suppressed" : "failed"
    }

    /// Whether [uid]'s fallback (`PacketTunnelProvider.sealFallback`) may take the sealed copy's place: never over one an
    /// unattended start runs ([startable], anyone's), nor over another user's or one that can't be read now (perhaps
    /// another user's); over none, one of [uid]'s that doesn't start (a failed sealing, a fallback whose sealing a crash
    /// interrupted, one kept from starting since they signed out), one an older version sealed for nobody, or one whose
    /// drop failed ([dropPending]: it goes anyway).
    static func mayFallback(_ uid: uid_t, seal: Seal, startable: Bool, dropPending: Bool) -> Bool {
        if startable { return false }
        if dropPending { return true }
        switch seal {
        case .none, .legacy: return true
        case .owner(let o): return o == uid
        case .unreadable: return false
        }
    }

    /// Whether a drop of [uid]'s fallback once Connect on Demand is off applies to the copy there now: only that very
    /// fallback ([expected], the sealing the app was told), still [uid]'s and still one ([fallback]), with an id read now
    /// ([current]). Anything else, or anything that can't be told, stays: it holds no account, so nothing is lost by
    /// keeping it, and a copy sealed since must never go with it.
    static func dropsFallback(_ uid: uid_t, expected: String, current: String?, seal: Seal, fallback: Bool) -> Bool {
        guard fallback, seal == .owner(uid), let current, let now = UUID(uuidString: current), let then = UUID(uuidString: expected) else { return false }
        return now == then
    }

    /// Whether [uid] may seal a configuration without running it (a pause runs another): only while their engine runs
    /// (a failed reload's included: it is still theirs) and is the one that ran when they asked, never once they signed out
    /// or reset since, and never after the sealed copy was withdrawn since (a late answer can't replace a newer copy, nor
    /// bring back one a failed change withdrew). Nil: go ahead; otherwise the reply.
    static func maySeal(_ uid: uid_t, running owner: uid_t?, epoch: (asked: Int, now: Int), engine: (asked: Int, now: Int),
                        seals: (asked: Int, now: Int)) -> [String: String]? {
        guard owner == uid else { return owner == nil ? ["error": "Not running"] : ["error": otherUser, "foreign": "1"] }
        guard epoch.asked == epoch.now else { return ["error": "Signed out while checking the configuration"] }
        guard engine.asked == engine.now, seals.asked == seals.now else { return ["error": "The connection changed meanwhile. Try again."] }
        return nil
    }

    /// The user whose sealed copy goes now: one who signed out while it couldn't be read, now that it can (`forgotten`:
    /// whether that user's marker is there). Anyone else's copy stays.
    static func signedOut(_ seal: Seal, forgotten: (uid_t) -> Bool) -> uid_t? {
        guard case .owner(let o) = seal, forgotten(o) else { return nil }
        return o
    }

    static func reset(_ uid: uid_t, running owner: uid_t?) -> Reset {
        if let owner, owner != uid { return .ownIdentity }
        return .everything
    }

    /// Only a live engine of the caller's and a readable, safe seal (or no seal) can leave the tunnel alone.
    static func mayResetUnusedIdentity(_ uid: uid_t, running owner: uid_t?, engine: (asked: Int, now: Int?),
                                       epoch: (asked: Int, now: Int), current: String?, sealed: () throws -> Data?) -> Bool {
        guard mayUse(uid, running: owner), engine.asked == engine.now, epoch.asked == epoch.now, let current else { return false }
        func unused(_ config: String) throws -> Bool {
            // `owned` rewrites every Tailscale endpoint's state directory, even if the config omitted it.
            // The checked, canonical config can stay identical only when there is no such endpoint.
            let checked = try ConfigVet.check(config)
            return try ConfigVet.owned(checked, by: uid) == checked
        }
        do {
            guard try unused(current) else { return false }
            guard let data = try sealed() else { return true }
            guard SealedPolicy.accepts(data, appStarted: false), let copy = SealedPolicy.decode(data), copy.owner == uid else { return false }
            return try unused(copy.config)
        } catch { return false }
    }
}

/// The sealed copy an unattended start runs, the user whose app staged it and its search domain (see `Staging.Entry`),
/// written as one sealed file.
nonisolated enum SealedPolicy {
    /// [fallback]: the credential-free configuration sealed when Connect on Demand couldn't be turned off
    /// (`PacketTunnelProvider.sealFallback`).
    static func encode(_ config: String, owner: uid_t, search: String? = nil, fallback: Bool = false, setup: String? = nil) -> Data? {
        var o: [String: Any] = ["config": config, "owner": NSNumber(value: owner)]
        o["search"] = search
        o["setup"] = setup
        o["format"] = format
        if fallback { o["fallback"] = true }
        return try? JSONSerialization.data(withJSONObject: o, options: [.sortedKeys])
    }

    /// Which build wrote a sealed copy. Raised when what an older build sealed must not run by itself any more: 2 = IVPN
    /// tunnels carry their quantum-safe preshared key, so an older copy may hold a plain IVPN tunnel.
    static let format = 2

    struct PublicationRecord: Codable, Equatable, Sendable {
        struct ID: Codable, Equatable, Sendable {
            let namespace: UUID
            let generation: UInt64
            let nonce: UUID

            fileprivate func follows(_ predecessor: ID?) -> Bool {
                guard let predecessor else { return generation == 1 }
                return generation > 1 && predecessor.generation == generation - 1
                    && predecessor.namespace == namespace && predecessor.nonce != nonce
            }
        }

        var version = 1
        let id: ID
        let predecessor: ID?
        let owner: uid_t
        let storeID: UUID
        let setupRevision: UInt64
        let accountIncarnation: UUID
        let setupStamp: String
        let profile: String?
        let appRecordDigest: Data
        let configRevision: String
        let search: String?
        let manifestDigest: Data
    }

    enum PublicationState: Equatable, Sendable {
        case legacy
        case published(PublicationRecord)
        case withdrawn(UUID)
    }

    struct PublishedCopy: Sendable {
        let config: String
        let owner: uid_t
        let search: String?
        let fallback: Bool
        let publication: PublicationState
    }

    private struct Withdrawal: Decodable {
        let version: Int
        let withdrawn: UUID
    }

    /// Prepare bytes for a future conditional publish. The caller must verify the live run, app record and predecessor.
    static func encodePublished(_ data: Data, record: PublicationRecord) -> Data? {
        guard let fields = try? JSONEncoder().encode(record),
              let publication = try? JSONSerialization.jsonObject(with: fields),
              let marked = markingPublication(in: data, as: publication),
              decodeWithPublication(marked)?.publication == .published(record) else { return nil }
        return marked
    }

    /// Withdraw authority while retaining all existing seal fields. The caller owns the atomic replacement.
    static func withdrawPublication(_ data: Data) -> Data? {
        markingPublication(in: data, as: ["version": 1, "withdrawn": UUID().uuidString])
    }

    private static func markingPublication(in data: Data, as publication: Any) -> Data? {
        guard var object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let n = object["format"] as? NSNumber, n == NSNumber(value: format),
              let copy = decodeWithPublication(object),
              let owner = object["owner"] as? NSNumber, owner == NSNumber(value: copy.owner) else { return nil }
        object["publication"] = publication
        return try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
    }

    /// Whether a sealed copy may run now. A start the app asked for runs the configuration the app just made, so the
    /// sealed copy plays no part; an unattended start (Connect on Demand, boot) runs only a copy this build wrote: an older
    /// one is refused, and the app seals a current one when it connects.
    static func accepts(_ data: Data, appStarted: Bool) -> Bool {
        if appStarted { return true }
        guard let o = try? JSONSerialization.jsonObject(with: data) as? [String: Any], let n = o["format"] as? NSNumber,
              CFGetTypeID(n) == CFNumberGetTypeID() else { return false }
        guard n.intValue >= format else { return false }
        guard o["publication"] != nil else { return true }
        // The current unattended reader has no way to verify an active publication against the app's record.
        if case .withdrawn = decodeWithPublication(o)?.publication { return true }
        return false
    }

    /// Nil for anything else, a configuration sealed by an older version (no owner) included: nobody may start that one.
    /// No search domain (sealed by an older version) leaves it to the VPN profile.
    static func decode(_ data: Data) -> (config: String, owner: uid_t, search: String?, fallback: Bool)? {
        guard let copy = decodeWithPublication(data) else { return nil }
        return (copy.config, copy.owner, copy.search, copy.fallback)
    }

    static func decodeWithPublication(_ data: Data) -> PublishedCopy? {
        guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
        return decodeWithPublication(object)
    }

    private static func decodeWithPublication(_ o: [String: Any]) -> PublishedCopy? {
        guard let config = o["config"] as? String,
              let n = o["owner"] as? NSNumber, CFGetTypeID(n) == CFNumberGetTypeID(), let owner = uid_t(exactly: n.int64Value) else { return nil }
        let rawSearch = o["search"] as? String
        let search = rawSearch.map { $0.isEmpty || Staging.isSearchDomain($0) ? $0 : "" }
        let fallback = (o["fallback"] as? NSNumber).map { CFGetTypeID($0) == CFBooleanGetTypeID() && $0.boolValue } ?? false
        guard let publication = publicationState(in: o, config: config, owner: owner, search: search) else { return nil }
        return PublishedCopy(config: config, owner: owner, search: search, fallback: fallback, publication: publication)
    }

    private static func publicationState(in o: [String: Any], config: String, owner: uid_t, search: String?) -> PublicationState? {
        guard let value = o["publication"] else { return .legacy }
        guard let formatNumber = o["format"] as? NSNumber, formatNumber == NSNumber(value: format),
              let exactOwner = o["owner"] as? NSNumber, exactOwner == NSNumber(value: owner),
              let fields = value as? [String: Any],
              let bytes = try? JSONSerialization.data(withJSONObject: fields) else { return nil }
        if fields["withdrawn"] != nil {
            guard fields.count == 2, let marker = try? JSONDecoder().decode(Withdrawal.self, from: bytes),
                  marker.version == 1 else { return nil }
            return .withdrawn(marker.withdrawn)
        }
        guard o["fallback"] == nil, let setup = o["setup"] as? String, SetupStamp.valid(setup),
              o["search"] == nil || (o["search"] as? String).map({ $0 == search }) == true,
              let record = try? JSONDecoder().decode(PublicationRecord.self, from: bytes),
              record.version == 1, record.id.follows(record.predecessor), record.setupRevision > 0,
              record.owner == owner, record.setupStamp == setup, record.search == search,
              record.configRevision == Staging.revision(config, search: search),
              record.appRecordDigest.count == 32, record.manifestDigest.count == 32 else { return nil }
        return .published(record)
    }
}

/// Which setup a sealed copy was built from. The app renews its stamp whenever the setup changes and tells the extension
/// (`noteSetup`), with a credential-free fallback for that setup. An unattended start runs a sealed copy only while its
/// stamp is the latest noted for its owner: after any change made while the tunnel was off or paused that the app couldn't
/// reseal, the old copy (which may run what the change rules out) gives way to the fallback, which keeps the Mac online
/// and blocked apps blocked until the app replaces it with the current setup.
nonisolated enum SetupStamp {
    /// What the extension keeps per user: the latest stamp and that setup's fallback ("" for none).
    static func encode(stamp: String, fallback: String) -> Data? {
        try? JSONSerialization.data(withJSONObject: ["stamp": stamp, "fallback": fallback], options: [.sortedKeys])
    }

    static func decode(_ data: Data) -> (stamp: String, fallback: String)? {
        guard let o = try? JSONSerialization.jsonObject(with: data) as? [String: Any], let stamp = o["stamp"] as? String, !stamp.isEmpty,
              let fallback = o["fallback"] as? String else { return nil }
        return (stamp, fallback)
    }

    /// The stamp a sealed copy carries; nil for one sealed without (an older app or extension).
    static func of(sealed data: Data) -> String? {
        (try? JSONSerialization.jsonObject(with: data) as? [String: Any])?["setup"] as? String
    }

    /// A stamp is an id the app made: short, plain characters.
    static func valid(_ stamp: String) -> Bool { stamp.utf8.count <= 64 && stamp.wholeMatch(of: /[A-Za-z0-9-]+/) != nil }

    enum Unattended: Equatable { case sealed, fallback, refused }

    /// What an unattended start runs for a sealed copy stamped [sealed] (a [fallbackCopy] holds no account and is never
    /// stale): the copy itself while nothing was noted for its owner ([noted] `.none`, an app older than stamps) or the
    /// note is its stamp; otherwise the noted fallback when there is one ([hasFallback]), else nothing. A note that exists
    /// but can't be read ([noted] `.unreadable`) can't vouch for the copy.
    enum Noted: Equatable { case none, unreadable, stamp(String) }

    static func unattended(sealed: String?, fallbackCopy: Bool, noted: Noted, hasFallback: Bool) -> Unattended {
        if fallbackCopy { return .sealed }
        switch noted {
        case .none: return .sealed
        case .stamp(let s) where s == sealed: return .sealed
        case .stamp, .unreadable: return hasFallback ? .fallback : .refused
        }
    }
}

/// The Tailscale node identity in the state the extension seals for a user (tsnet's FileStore JSON: each state key's bytes
/// in base64). The app is told it once that state is stored for good, so it can stop putting the auth key into every
/// configuration (see `EngineWire.Tailscale.sealed`).
nonisolated enum TailscaleIdentity {
    /// Whether a configuration needs its own callbacks into the Tailscale state: another account, or an account whose
    /// identity was erased while the engine ran ([retired]: those callbacks stay closed). [next] nil = no Tailscale in it.
    static func needsNewCallbacks(current: String?, retired: Bool, next: String?) -> Bool {
        guard let next else { return current == nil }
        return retired || current != next
    }

    /// Each engine owns one immutable handle. A late callback can only reach its original file.
    struct Record: Sendable {
        private let name: String
        init(owner: uid_t, account: String) {
            name = ConfigVet.tailscaleDirectory(owner, account: account)
        }
        func read(_ vault: Sealed) throws -> Data? { try vault.open(name) }
        func write(_ data: Data?, in vault: Sealed) -> Bool { vault.write(name, data) }
    }

    /// The current profile's control server, node public key and stable node id; nil unless the state holds all of it
    /// the way tsnet reads it at a start: the machine key, the current profile listed among the known ones (with the same
    /// node and server), and that profile's node key. A node that never signed in, or signed out, has none; so does a
    /// layout this doesn't know.
    static func parse(_ state: String) -> (control: String, node: Data, nodeID: String)? {
        guard let keys = try? JSONSerialization.jsonObject(with: Data(state.utf8)) as? [String: Any] else { return nil }
        func value(_ k: String) -> Data? { (keys[k] as? String).flatMap { Data(base64Encoded: $0) }.flatMap { $0.isEmpty ? nil : $0 } }
        func object(_ d: Data?) -> [String: Any]? { d.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] } }
        guard let machine = value("_machinekey").map({ String(decoding: $0, as: UTF8.self) }), key(machine) != nil,
              let current = value("_current-profile").map({ String(decoding: $0, as: UTF8.self) }), current.hasPrefix("profile-"),
              let prefs = object(value(current)), let control = prefs["ControlURL"] as? String, !control.isEmpty,
              let persist = prefs["Config"] as? [String: Any], let nodeID = persist["NodeID"] as? String, !nodeID.isEmpty,
              let node = (persist["PrivateNodeKey"] as? String).flatMap(key),
              let pair = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: node),
              let known = object(value("_profiles")),
              known.contains(where: { id, p in
                  // Known profiles are looked up by their ID: an entry without one, or filed under another, isn't this one.
                  guard let p = p as? [String: Any], let pid = p["ID"] as? String, !pid.isEmpty, pid == id,
                        p["Key"] as? String == current, p["NodeID"] as? String == nodeID else { return false }
                  let server = p["ControlURL"] as? String ?? ""
                  return server.isEmpty || server == control
              }) else { return nil }
        return (control, pair.publicKey.rawRepresentation, nodeID)
    }

    /// What the extension tells about one engine's Tailscale state, kept apart from the engine so it can be tested.
    struct Tracker {
        let owner: uid_t
        let account: String
        /// The identity to tell and the stable id of the node it names; nil while there is none to tell.
        private(set) var told: (node: String, sealed: EngineWire.Tailscale.SealedIdentity)?
        /// The identity in the state read at the engine's last start or reload.
        private var loaded: String?
        /// A write failed since that read: what is sealed may differ from what runs (a later write can seal an older profile
        /// beside newer keys), so nothing is told until the state is read again.
        private var unsaved = false

        init(owner: uid_t, account: String = "") { self.owner = owner; self.account = account }

        /// The engine read its state from the seal at a start or reload (nil: none, or it couldn't be read).
        mutating func read(_ state: String?) {
            unsaved = false
            let found = identity(state)
            loaded = found?.id
            told = found.map { ($0.node, .init(id: $0.id, control: $0.control, restored: true)) }
        }

        /// The engine's state was sealed.
        mutating func wrote(_ state: String?) {
            let found = unsaved ? nil : identity(state)
            told = found.map { ($0.node, .init(id: $0.id, control: $0.control, restored: $0.id == loaded)) }
        }

        /// Sealing the engine's state failed.
        mutating func failed() {
            unsaved = true
            told = nil
        }

        /// The engine is replaced (a reload) or gone: nothing is told until it has read its state.
        mutating func reset() {
            loaded = nil
            unsaved = false
            told = nil
        }

        private func identity(_ state: String?) -> (id: String, control: String, node: String)? {
            state.flatMap(parse).map { (TailscaleIdentity.id(owner: owner, control: $0.control, node: $0.node, account: account), $0.control, $0.nodeID) }
        }
    }

    /// Bound to the user and the control server as well as the node: the app keeps it only for the setup it enrolled.
    static func id(owner: uid_t, control: String, node: Data, account: String = "") -> String {
        let text = "unbraid tailscale identity\n\(owner)\n\(control)\n" + (account.isEmpty ? "" : account + "\n")
        return SHA256.hash(data: Data(text.utf8) + node).map { String(format: "%02x", $0) }.joined()
    }

    /// A private key as tsnet writes it, "privkey:" and 64 hex digits; nil for the zero key it writes for none.
    private static func key(_ text: String) -> Data? {
        guard text.hasPrefix("privkey:") else { return nil }
        let hex = Array(text.utf8.dropFirst(8))
        func nibble(_ c: UInt8) -> UInt8? {
            switch c {
            case 48...57: c - 48
            case 97...102: c - 87
            default: nil
            }
        }
        guard hex.count == 64 else { return nil }
        var bytes = Data(capacity: 32)
        for i in stride(from: 0, to: 64, by: 2) {
            guard let hi = nibble(hex[i]), let lo = nibble(hex[i + 1]) else { return nil }
            bytes.append(hi << 4 | lo)
        }
        return bytes.contains { $0 != 0 } ? bytes : nil
    }
}

/// A stable lock file's identity, pinned from an independently trusted reference, never from a lock attempt.
nonisolated struct RenewalLockIdentity: Equatable, Sendable {
    let device: dev_t
    let inode: ino_t

    static let name = "renewal.lock"
    // The earlier gate requires 0600. A trusted cutover holds its exclusive lock while
    // changing this marker on the same inode, so an earlier writer cannot enter afterward.
    static let currentMode: mode_t = 0o400
    /// What the previous build required. A lock it left behind is the same trusted inode: a current
    /// writer upgrades it once, under the exclusive lock, and the earlier writer is refused afterward.
    static let legacyMode: mode_t = 0o600

    fileprivate func matches(_ info: stat, mode: mode_t = Self.currentMode) -> Bool {
        info.st_dev == device && info.st_ino == inode && info.st_nlink == 1
            && info.st_uid == geteuid() && (info.st_mode & S_IFMT) == S_IFREG
            && (info.st_mode & 0o7777) == mode
    }
}

/// The result of one attempt at the operation itself. Contention has no evidence or retry authority.
nonisolated enum RenewalGateOutcome<Value: Sendable>: Sendable {
    case entered(Value)
    case busy
    case unavailable
    case lost

    fileprivate var value: Value? {
        guard case .entered(let result) = self else { return nil }
        return result
    }
}

extension RenewalGateOutcome: Equatable where Value: Equatable {}

// One synchronous gate covers the global seal slot. Lock order is local mutex, fresh file lock, then evidence.
private nonisolated enum RenewalGate {
    private struct Held {
        let file: URL
        let identity: RenewalLockIdentity
        let fd: Int32

        var current: Bool {
            var opened = stat(), named = stat()
            return fstat(fd, &opened) == 0 && identity.matches(opened)
                && lstat(file.path, &named) == 0 && identity.matches(named)
        }
    }

    private static let mutex = Mutex(())
    private static let heldKey = "app.unbraid.renewal-gate"

    static func current(file: URL, identity: RenewalLockIdentity) -> Bool {
        guard let held = Thread.current.threadDictionary[heldKey] as? Held else { return false }
        return held.file == file && held.identity == identity && held.current
    }

    static func run<T: Sendable>(file: URL, identity: RenewalLockIdentity, _ body: () -> T) -> RenewalGateOutcome<T> {
        let thread = Thread.current.threadDictionary
        // A synchronous callback must never reenter, even through a different ledger.
        guard thread[heldKey] == nil else { return .unavailable }
        return mutex.withLock { _ in
            let fd = Darwin.open(file.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
            guard fd >= 0 else { return .unavailable }
            defer { Darwin.close(fd) }
            let held = Held(file: file, identity: identity, fd: fd)
            // Sidecar is provisioned separately and must never be replaced while it can be used.
            var legacy = false
            if !held.current {
                var opened = stat(), named = stat()
                legacy = fstat(fd, &opened) == 0 && lstat(file.path, &named) == 0
                    && [opened, named].allSatisfy { identity.matches($0, mode: RenewalLockIdentity.legacyMode) }
                guard legacy else { return .unavailable }
            }
            if flock(fd, LOCK_EX | LOCK_NB) != 0 {
                let failure = errno
                // Contention on a lock that is not yet upgraded still proves nothing about its state.
                guard (failure == EWOULDBLOCK || failure == EAGAIN), legacy || held.current else { return .unavailable }
                return .busy
            }
            if legacy {
                // Upgrade under the exclusive lock, after rechecking the same pinned inode.
                var opened = stat(), named = stat()
                guard fstat(fd, &opened) == 0, lstat(file.path, &named) == 0,
                      [opened, named].allSatisfy({ identity.matches($0, mode: RenewalLockIdentity.legacyMode) }),
                      fchmod(fd, RenewalLockIdentity.currentMode) == 0 else { return .unavailable }
            }
            guard held.current else { return .unavailable }
            thread[heldKey] = held
            defer { thread.removeObject(forKey: heldKey) }
            let result = body()
            return held.current ? .entered(result) : .lost
        }
    }
}

/// Saved renewal evidence for the extension's credential-bearing copies. The caller must serialize
/// any future transition with admission and supply an independent anchor and verified seal metadata.
nonisolated struct RenewalLedger: Sendable {
    struct Owner: Codable, Equatable, Sendable {
        let uid: uid_t
        let incarnation: UUID
    }

    struct Operation: Codable, Equatable, Sendable {
        let generation: UInt64
        let revision: UInt64
        let nonce: UUID
    }

    enum Phase: String, Codable, Equatable, Sendable { case enrolled, withdrawn, active }

    struct SealStamp: Codable, Equatable, Sendable {
        let owner: Owner
        let operation: Operation
        let setup: String
        let content: Data

        init(owner: Owner, operation: Operation, setup: String, bytes: Data) {
            self.owner = owner
            self.operation = operation
            self.setup = setup
            content = RenewalLedger.digest(bytes)
        }
    }

    struct Version: Codable, Equatable, Sendable {
        let epoch: UUID
        let sequence: UInt64

        var successor: Self? {
            guard sequence < UInt64.max else { return nil }
            return .init(epoch: epoch, sequence: sequence + 1)
        }
    }

    struct WithdrawalProof: Codable, Equatable, Sendable {
        let sealSlot: Version
        let eligibility: Version
    }

    struct ActivationProof: Codable, Equatable, Sendable {
        let priorSlot: Version
        let targetSlot: Version
        let eligibility: Version
        let slotChange: RenewalSealSlot.Change?

        init(priorSlot: Version, targetSlot: Version, eligibility: Version, slotChange: RenewalSealSlot.Change? = nil) {
            self.priorSlot = priorSlot
            self.targetSlot = targetSlot
            self.eligibility = eligibility
            self.slotChange = slotChange
        }

        var valid: Bool {
            guard priorSlot.successor == targetSlot else { return false }
            guard let slotChange else { return true }
            return slotChange.matchesVersions(prior: priorSlot, target: targetSlot)
        }
    }

    struct Journal: Codable, Equatable, Sendable {
        let format: UInt8
        let owner: Owner
        let operation: Operation
        let phase: Phase
        let priorAnchor: Anchor?
        let priorSeal: SealStamp?
        let activeSeal: SealStamp?
        let withdrawalSetup: String?
        let withdrawalProof: WithdrawalProof?
        let activationProof: ActivationProof?

        init(format: UInt8, owner: Owner, operation: Operation, phase: Phase, priorAnchor: Anchor?,
             priorSeal: SealStamp?, activeSeal: SealStamp?, withdrawalSetup: String? = nil,
             withdrawalProof: WithdrawalProof? = nil, activationProof: ActivationProof? = nil) {
            self.format = format
            self.owner = owner
            self.operation = operation
            self.phase = phase
            self.priorAnchor = priorAnchor
            self.priorSeal = priorSeal
            self.activeSeal = activeSeal
            self.withdrawalSetup = withdrawalSetup
            self.withdrawalProof = withdrawalProof
            self.activationProof = activationProof
        }

        var valid: Bool {
            guard format == 1,
                  activationProof.map({ phase == .active && $0.valid }) ?? true,
                  withdrawalProof == nil || withdrawalSetup != nil,
                  withdrawalSetup.map({ phase == .withdrawn && SetupStamp.valid($0) }) ?? true,
                  priorSeal.map({
                $0.owner == owner && $0.operation.generation < operation.generation
                    && $0.operation.revision < operation.revision && SetupStamp.valid($0.setup)
                    && $0.content.count == 32
            }) ?? true else { return false }
            if phase == .enrolled {
                return operation.generation == 0 && operation.revision == 0
                    && priorAnchor == nil && priorSeal == nil && activeSeal == nil
            }
            guard let priorAnchor, priorAnchor.owner == owner, priorAnchor.journalDigest.count == 32,
                  operation.generation > 0, operation.revision > priorAnchor.operation.revision,
                  operation.nonce != priorAnchor.operation.nonce else { return false }
            if phase == .withdrawn {
                return priorAnchor.phase != .withdrawn
                    && priorAnchor.operation.generation == operation.generation - 1 && activeSeal == nil
            }
            guard let activeSeal else { return false }
            return priorAnchor.phase == .withdrawn && priorAnchor.operation.generation == operation.generation
                && activeSeal.owner == owner && activeSeal.operation == operation
                && SetupStamp.valid(activeSeal.setup) && activeSeal.content.count == 32
        }
    }

    struct Anchor: Codable, Equatable, Sendable {
        let owner: Owner
        let operation: Operation
        let phase: Phase
        let journalDigest: Data

        // Absence of both stores does not establish a first use. Production enrollment is separate.
        static func binding(_ journal: Journal, bytes: Data) -> Self {
            .init(owner: journal.owner, operation: journal.operation, phase: journal.phase,
                  journalDigest: RenewalLedger.digest(bytes))
        }
    }

    struct WithdrawalIntent: Equatable, Sendable {
        let predecessor: Anchor
        let target: Journal
        let targetBytes: Data
        let binding: Anchor

        var valid: Bool {
            target.phase == .withdrawn && target.priorAnchor == predecessor
                && target.owner == predecessor.owner && target.withdrawalProof != nil
                && binding == Anchor.binding(target, bytes: targetBytes)
                && (try? RenewalLedger.encode(target)) == targetBytes
        }
    }

    struct ActivationIntent: Codable, Equatable, Sendable {
        let predecessor: Anchor
        let target: Journal
        let targetBytes: Data
        let binding: Anchor
        let slotChange: RenewalSealSlot.Change?
        private let slotChangeDigest: Data?

        init(predecessor: Anchor, target: Journal, targetBytes: Data, binding: Anchor,
             slotChange: RenewalSealSlot.Change? = nil) {
            self.predecessor = predecessor
            self.target = target
            self.targetBytes = targetBytes
            self.binding = binding
            self.slotChange = slotChange
            slotChangeDigest = slotChange?.digest(boundTo: binding)
        }

        private enum CodingKeys: String, CodingKey {
            case predecessor, target, targetBytes, binding, slotChange, slotChangeDigest
        }

        init(from decoder: Decoder) throws {
            let fields = try decoder.container(keyedBy: CodingKeys.self)
            predecessor = try fields.decode(Anchor.self, forKey: .predecessor)
            target = try fields.decode(Journal.self, forKey: .target)
            targetBytes = try fields.decode(Data.self, forKey: .targetBytes)
            binding = try fields.decode(Anchor.self, forKey: .binding)
            // Only the independently pinned slot has a durable intent representation.
            slotChange = try fields.decode(RenewalSealSlot.Change.self, forKey: .slotChange)
            slotChangeDigest = try fields.decode(Data.self, forKey: .slotChangeDigest)
            guard valid, pinsMatchJournal else {
                throw DecodingError.dataCorruptedError(forKey: .slotChange, in: fields,
                                                       debugDescription: "Inconsistent renewal activation intent")
            }
        }

        func encode(to encoder: Encoder) throws {
            guard let slotChange, let slotChangeDigest, valid, pinsMatchJournal else {
                throw Fail("Invalid pinned activation intent")
            }
            var fields = encoder.container(keyedBy: CodingKeys.self)
            try fields.encode(predecessor, forKey: .predecessor)
            try fields.encode(target, forKey: .target)
            try fields.encode(targetBytes, forKey: .targetBytes)
            try fields.encode(binding, forKey: .binding)
            try fields.encode(slotChange, forKey: .slotChange)
            try fields.encode(slotChangeDigest, forKey: .slotChangeDigest)
        }

        var valid: Bool {
            guard predecessor.phase == .withdrawn, target.phase == .active,
                  target.priorAnchor == predecessor, target.owner == predecessor.owner,
                  let proof = target.activationProof, proof.valid,
                  binding == Anchor.binding(target, bytes: targetBytes),
                  (try? RenewalLedger.encode(target)) == targetBytes else { return false }
            guard let slotChange else { return slotChangeDigest == nil }
            return slotChange.matchesVersions(prior: proof.priorSlot, target: proof.targetSlot)
                && slotChange.digest(boundTo: binding) == slotChangeDigest
        }

        // The canonical owner journal commits both pins, including the predecessor overwritten by installation.
        var pinsMatchJournal: Bool { slotChange == target.activationProof?.slotChange }
    }

    enum ProtectedAnchor: Equatable, Sendable {
        case stable(Anchor), withdrawing(WithdrawalIntent), withdrawnClean(Anchor), activating(ActivationIntent)

        var owner: Owner {
            switch self {
            case .stable(let anchor), .withdrawnClean(let anchor): anchor.owner
            case .withdrawing(let intent): intent.target.owner
            case .activating(let intent): intent.target.owner
            }
        }
    }

    enum AnchorRead: Equatable, Sendable { case missing, unavailable, present(ProtectedAnchor) }
    enum State: Equatable, Sendable { case missing, unavailable, verified(Anchor, Journal) }

    private let vault: Sealed
    private let lockIdentity: RenewalLockIdentity
    private let readAnchor: @Sendable (uid_t) -> AnchorRead

    init(vault: Sealed, lockIdentity: RenewalLockIdentity, readAnchor: @escaping @Sendable (uid_t) -> AnchorRead) {
        self.vault = vault
        self.lockIdentity = lockIdentity
        self.readAnchor = readAnchor
    }

    private var lockFile: URL { vault.dir.appending(path: RenewalLockIdentity.name) }
    fileprivate var slotVault: Sealed { vault }

    fileprivate func withGate<T: Sendable>(_ body: () -> T) -> RenewalGateOutcome<T> {
        RenewalGate.run(file: lockFile, identity: lockIdentity, body)
    }

    fileprivate var gateCurrent: Bool { RenewalGate.current(file: lockFile, identity: lockIdentity) }

    static func name(for uid: uid_t) -> String { "renewal-ledger-\(uid).bin" }
    static func digest(_ bytes: Data) -> Data { Data(SHA256.hash(data: bytes)) }

    static func encode(_ journal: Journal) throws -> Data {
        guard journal.valid else { throw Fail("Invalid renewal journal") }
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return try encoder.encode(journal)
    }

    // These file-private operations run only while the shared gate is held.
    fileprivate func readProtected(_ uid: uid_t) -> AnchorRead {
        guard gateCurrent else { return .unavailable }
        let anchor = readAnchor(uid)
        return gateCurrent ? anchor : .unavailable
    }

    fileprivate func syncWithinGate() -> Bool { gateCurrent && vault.syncDirectory() && gateCurrent }

    fileprivate func confirmsWithinGate(_ anchor: Anchor, _ journal: Journal) -> Bool {
        syncWithinGate() && readWithinGate(journal.owner) == .verified(anchor, journal)
    }

    private static func open(_ bytes: Data, anchoredBy anchor: Anchor) -> Journal? {
        guard digest(bytes) == anchor.journalDigest,
              let journal = try? JSONDecoder().decode(Journal.self, from: bytes), journal.valid,
              journal.owner == anchor.owner, journal.operation == anchor.operation,
              journal.phase == anchor.phase else { return nil }
        return journal
    }

    fileprivate enum JournalSide { case predecessor, target, neither }

    fileprivate func journalSide(predecessor: Anchor, targetBytes: Data) -> JournalSide {
        guard gateCurrent, let bytes = try? vault.open(Self.name(for: predecessor.owner.uid)), gateCurrent
        else { return .neither }
        if bytes == targetBytes { return .target }
        return Self.open(bytes, anchoredBy: predecessor) == nil ? .neither : .predecessor
    }

    func read(_ owner: Owner) -> State {
        readOutcome(owner).value ?? .unavailable
    }

    func readOutcome(_ owner: Owner) -> RenewalGateOutcome<State> {
        withGate { readWithinGate(owner) }
    }

    fileprivate func readWithinGate(_ owner: Owner) -> State {
        guard gateCurrent else { return .unavailable }
        let stored: Data?
        do { stored = try vault.open(Self.name(for: owner.uid)) }
        catch { return .unavailable }

        switch (readProtected(owner.uid), stored) {
        case (.missing, nil): return .missing
        case (.present(let protected), .some(let bytes)):
            let anchor: Anchor
            switch protected {
            case .stable(let stable): anchor = stable
            case .withdrawnClean(let clean):
                guard clean.phase == .withdrawn else { return .unavailable }
                anchor = clean
            case .withdrawing, .activating: return .unavailable
            }
            guard anchor.owner == owner, let journal = Self.open(bytes, anchoredBy: anchor) else { return .unavailable }
            if case .withdrawnClean = protected, journal.withdrawalProof == nil { return .unavailable }
            return .verified(anchor, journal)
        default:
            return .unavailable
        }
    }

    #if UNBRAID_TESTS
    func replaceJournal(_ journal: Journal, for owner: Owner, bytes: Data) -> Bool {
        withGate { replaceWithinGate(journal, for: owner, bytes: bytes) }.value == true
    }
    #endif

    // Only the serialized transition controller may call this, after its exact-state comparison.
    // False after rename is uncertainty. Do not repair or undo it by overwriting the journal.
    fileprivate func replaceWithinGate(_ journal: Journal, for owner: Owner, bytes: Data,
                                       while current: () -> Bool = { true }) -> Bool {
        let name = Self.name(for: owner.uid)
        guard journal.owner == owner, (try? Self.encode(journal)) == bytes, gateCurrent,
              vault.replace(name, with: bytes, while: { gateCurrent && current() }), syncWithinGate() else { return false }
        return (try? vault.open(name)) == bytes && gateCurrent
    }

    #if UNBRAID_TESTS
    // A snapshot comparison for the ledger tests only; the inputs need not describe the current global slot.
    func matchesActiveSeal(owner: Owner, setup: String, seal: SealStamp?, bytes: Data,
                           slotVersion: Version?) -> Bool {
        withGate {
            matchesActiveSealWithinGate(owner: owner, setup: setup, seal: seal, bytes: bytes, slotVersion: slotVersion)
        }.value == true
    }
    #endif

    fileprivate func matchesActiveSealWithinGate(owner: Owner, setup: String, seal: SealStamp?, bytes: Data,
                                                 slotVersion: Version?) -> Bool {
        guard let seal, seal.owner == owner, seal.setup == setup, let slotVersion,
              case .verified(_, let journal) = readWithinGate(owner), journal.phase == .active,
              journal.activeSeal == seal, journal.activationProof?.targetSlot == slotVersion else { return false }
        return seal.content == Self.digest(bytes)
    }

    struct SealedAttempt: Equatable, Sendable {
        let nonce: UUID
        let eligibility: Version
        let slot: Version
        let seal: SealStamp
    }

    enum Consumption: Equatable, Sendable { case refused, consumed, uncertain }
}

/// Synchronous transition policy. All controllers share the ledger gate. Injected operations
/// must be synchronous and durable where indicated, and must never call a gated ledger or controller API.
nonisolated final class RenewalTransitions: Sendable {
    typealias Owner = RenewalLedger.Owner
    typealias Operation = RenewalLedger.Operation
    typealias Seal = RenewalLedger.SealStamp
    typealias Anchor = RenewalLedger.Anchor
    typealias ProtectedAnchor = RenewalLedger.ProtectedAnchor
    typealias Version = RenewalLedger.Version

    enum GlobalSeal: Equatable, Sendable {
        case missing, verified(Seal), legacy, unavailable

        fileprivate init(_ seal: Seal?) { self = seal.map(Self.verified) ?? .missing }
    }
    enum EngineUse: Equatable, Sendable { case idle, live, paused, unknown }

    struct Evidence: Sendable {
        let authenticatedOwner: Owner?
        let engine: EngineUse
        let onDemandSuspended: Bool
        let globalSeal: GlobalSeal
        let setup: String?
        let sealSlotVersion: Version?
        let eligibilityVersion: Version?
    }

    // Commit callbacks call this with a fresh snapshot while holding their mutation and eligibility locks.
    typealias EligibilityCheck = @Sendable (Evidence) -> Bool

    struct Request: Sendable {
        let owner: Owner
        let expected: Anchor
        let operation: Operation
        let priorSeal: Seal?
    }

    struct StageWithdrawal: Equatable, Sendable {
        let owner: Owner
        let operation: Operation
    }

    struct Receipt: Equatable, Sendable {
        let owner: Owner
        let operation: Operation
        let phase: RenewalLedger.Phase
    }
    enum Result: Equatable, Sendable {
        case refused, uncertain, committed(Receipt), reconciled(Receipt)
    }
    enum SlotReconciliation: Equatable, Sendable { case refused, uncertain, confirmed }

    private let ledger: RenewalLedger
    private let slot: RenewalSealSlot?
    private let evidence: @Sendable () -> Evidence
    /// Atomically checks the entire old anchor and durably commits the new one on success.
    private let commitAnchor: @Sendable (ProtectedAnchor, ProtectedAnchor, EligibilityCheck) -> Bool
    /// Compares the prior seal and slot version, then durably writes the exact planned target.
    /// False can be a lost reply. The caller must not install a second time.
    private let installSeal: (@Sendable (GlobalSeal, Version, Seal, Version, Data, EligibilityCheck) -> Bool)?
    /// For this exact owner and withdrawal, bars stages below its generation. Repeating it is
    /// idempotent and preserves stages at or above the floor, including stages added since the first call.
    private let invalidateStages: @Sendable (StageWithdrawal) -> Bool
    /// Proves the same withdrawal still bars old stages, without clearing anything.
    private let stagesInvalidated: @Sendable (StageWithdrawal) -> Bool

    init(ledger: RenewalLedger, evidence: @escaping @Sendable () -> Evidence,
         commitAnchor: @escaping @Sendable (ProtectedAnchor, ProtectedAnchor, EligibilityCheck) -> Bool,
         installSeal: @escaping @Sendable (GlobalSeal, Version, Seal, Version, Data, EligibilityCheck) -> Bool,
         invalidateStages: @escaping @Sendable (StageWithdrawal) -> Bool,
         stagesInvalidated: @escaping @Sendable (StageWithdrawal) -> Bool) {
        self.ledger = ledger
        self.slot = nil
        self.evidence = evidence
        self.commitAnchor = commitAnchor
        self.installSeal = installSeal
        self.invalidateStages = invalidateStages
        self.stagesInvalidated = stagesInvalidated
    }

    /// Persistent slot operations and their owner journal share one ledger and gate by construction.
    init(slot: RenewalSealSlot, evidence: @escaping @Sendable () -> Evidence,
         commitAnchor: @escaping @Sendable (ProtectedAnchor, ProtectedAnchor, EligibilityCheck) -> Bool,
         invalidateStages: @escaping @Sendable (StageWithdrawal) -> Bool,
         stagesInvalidated: @escaping @Sendable (StageWithdrawal) -> Bool) {
        self.ledger = slot.ledger
        self.slot = slot
        self.evidence = evidence
        self.commitAnchor = commitAnchor
        self.installSeal = nil
        self.invalidateStages = invalidateStages
        self.stagesInvalidated = stagesInvalidated
    }

    struct WithdrawalRequest: Sendable {
        let operation: Request
        let setup: String
        let proof: RenewalLedger.WithdrawalProof
    }

    /// The result describes persistence and never grants dispatch.
    func withdraw(_ request: WithdrawalRequest) -> Result {
        priorResult(withdrawOutcome(request))
    }

    func withdrawOutcome(_ request: WithdrawalRequest) -> RenewalGateOutcome<Result> {
        ledger.withGate {
            let call = request.operation
            guard call.expected.owner == call.owner, SetupStamp.valid(request.setup),
                  verifiesWithdrawal(request) else { return .refused }

            switch ledger.readProtected(call.owner.uid) {
            case .missing, .unavailable, .present(.activating):
                return .refused
            case .present(.withdrawing(let intent)):
                return finishWithdrawal(request, intent: intent, recovering: true)
            case .present(.withdrawnClean(let anchor)):
                return verifyCleanWithdrawal(request, anchor: anchor)
            case .present(.stable(let anchor)):
                guard case .verified(let verified, let previous) = ledger.readWithinGate(call.owner),
                      verified == anchor, anchor == call.expected, previous.phase != .withdrawn, previous.activeSeal == call.priorSeal,
                      anchor.operation.generation < UInt64.max,
                      call.operation.generation == anchor.operation.generation + 1,
                      advances(call.operation, after: previous) else { return .refused }

                let target = RenewalLedger.Journal(format: 1, owner: call.owner, operation: call.operation,
                    phase: .withdrawn, priorAnchor: anchor, priorSeal: call.priorSeal, activeSeal: nil,
                    withdrawalSetup: request.setup, withdrawalProof: request.proof)
                guard let bytes = try? RenewalLedger.encode(target), verifiesWithdrawal(request) else { return .refused }
                let intent = RenewalLedger.WithdrawalIntent(predecessor: anchor, target: target, targetBytes: bytes,
                    binding: Anchor.binding(target, bytes: bytes))
                // No subsequent work from an uncertain compare-and-swap. Query the same intent next time.
                let eligible = eligibilityCheck(owner: call.owner, setup: request.setup, version: request.proof.eligibility)
                guard commitAnchor(.stable(anchor), .withdrawing(intent), eligible) else { return .uncertain }
                return finishWithdrawal(request, intent: intent, recovering: false)
            }
        }
    }

    private func finishWithdrawal(_ request: WithdrawalRequest, intent: RenewalLedger.WithdrawalIntent,
                                  recovering: Bool) -> Result {
        let call = request.operation
        guard intent.valid, matches(request, journal: intent.target) else { return .refused }
        func current() -> Bool {
            ledger.readProtected(call.owner.uid) == .present(.withdrawing(intent)) && verifiesWithdrawal(request)
        }
        guard current() else { return .uncertain }

        switch ledger.journalSide(predecessor: intent.predecessor, targetBytes: intent.targetBytes) {
        case .predecessor:
            guard current(), ledger.journalSide(predecessor: intent.predecessor, targetBytes: intent.targetBytes) == .predecessor,
                  ledger.replaceWithinGate(intent.target, for: call.owner, bytes: intent.targetBytes) else {
                return .uncertain
            }
        case .target:
            // Interrupted directory sync can leave the right rename visible. Sync and compare, never rewrite.
            guard current(), ledger.syncWithinGate() else { return .uncertain }
        case .neither:
            return .uncertain
        }

        let stages = StageWithdrawal(owner: call.owner, operation: call.operation)
        guard ledger.journalSide(predecessor: intent.predecessor, targetBytes: intent.targetBytes) == .target, current() else { return .uncertain }
        if !stagesInvalidated(stages) {
            guard current(), invalidateStages(stages) else { return .uncertain }
        }
        let eligible = eligibilityCheck(owner: call.owner, setup: request.setup, version: request.proof.eligibility)
        guard stagesInvalidated(stages), ledger.journalSide(predecessor: intent.predecessor, targetBytes: intent.targetBytes) == .target, current(),
              commitAnchor(.withdrawing(intent), .withdrawnClean(intent.binding), eligible) else { return .uncertain }

        guard ledger.gateCurrent, stagesInvalidated(stages),
              ledger.readProtected(call.owner.uid) == .present(.withdrawnClean(intent.binding)),
              ledger.readWithinGate(call.owner) == .verified(intent.binding, intent.target),
              verifiesWithdrawal(request) else { return .uncertain }
        let receipt = Receipt(owner: call.owner, operation: call.operation, phase: .withdrawn)
        return recovering ? .reconciled(receipt) : .committed(receipt)
    }

    private func verifyCleanWithdrawal(_ request: WithdrawalRequest, anchor: Anchor) -> Result {
        let call = request.operation
        guard case .verified(let verified, let journal) = ledger.readWithinGate(call.owner),
              verified == anchor, matches(request, journal: journal) else { return .refused }
        let stages = StageWithdrawal(owner: call.owner, operation: call.operation)
        // The stored clean state implies the older stages were fenced. A replay may prove the same
        // barrier again for this operation. It may not clear newer-generation stages or rewrite evidence.
        guard ledger.confirmsWithinGate(anchor, journal), verifiesWithdrawal(request),
              stagesInvalidated(stages),
              ledger.readProtected(call.owner.uid) == .present(.withdrawnClean(anchor)),
              verifiesWithdrawal(request) else { return .uncertain }
        return .reconciled(.init(owner: call.owner, operation: call.operation, phase: .withdrawn))
    }

    private func matches(_ request: WithdrawalRequest, journal: RenewalLedger.Journal) -> Bool {
        journal.phase == .withdrawn && journal.owner == request.operation.owner
            && repeats(request.operation, journal) && journal.withdrawalSetup == request.setup
            && journal.withdrawalProof == request.proof
    }

    private func verifiesWithdrawal(_ request: WithdrawalRequest) -> Bool {
        let call = request.operation
        return verifiesActivation(call.owner, setup: request.setup, global: GlobalSeal(call.priorSeal),
                                  slot: request.proof.sealSlot, eligibility: request.proof.eligibility)
    }

    func activate(_ request: Request, setup: String, replacement: Data) -> Result {
        priorResult(activateOutcome(request, setup: setup, replacement: replacement))
    }

    func activateOutcome(_ request: Request, setup: String, replacement: Data) -> RenewalGateOutcome<Result> {
        ledger.withGate {
            guard request.expected.owner == request.owner, request.expected.phase == .withdrawn,
                  SetupStamp.valid(setup), !replacement.isEmpty else { return .refused }
            let seal = Seal(owner: request.owner, operation: request.operation, setup: setup, bytes: replacement)
            let stages = StageWithdrawal(owner: request.owner, operation: request.expected.operation)

            switch ledger.readProtected(request.owner.uid) {
            case .present(.activating(let intent)):
                guard (slot != nil) == (intent.slotChange != nil) else { return .refused }
                // Recovery never starts a seal write, including when the slot still has the exact prior.
                return finishActivation(request, seal: seal, stages: stages, intent: intent, recovering: true)
            case .present(.stable(let anchor)):
                guard case .verified(let verified, let journal) = ledger.readWithinGate(request.owner),
                      verified == anchor, journal.phase == .active, repeats(request, journal),
                      journal.activeSeal == seal, let proof = journal.activationProof,
                      verifiesActivation(request.owner, setup: setup, global: .verified(seal),
                                         slot: proof.targetSlot, eligibility: proof.eligibility) else { return .refused }
                guard ledger.confirmsWithinGate(anchor, journal), stagesInvalidated(stages),
                      ledger.readProtected(request.owner.uid) == .present(.stable(anchor)),
                      verifiesActivation(request.owner, setup: setup, global: .verified(seal),
                                         slot: proof.targetSlot, eligibility: proof.eligibility) else { return .uncertain }
                return .reconciled(.init(owner: request.owner, operation: request.operation, phase: .active))
            case .present(.withdrawnClean(let prior)):
                guard prior == request.expected,
                      case .verified(let verified, let previous) = ledger.readWithinGate(request.owner),
                      verified == prior, previous.phase == .withdrawn, previous.priorSeal == request.priorSeal,
                      let withdrawal = previous.withdrawalProof, let targetSlot = withdrawal.sealSlot.successor,
                      request.operation.generation == prior.operation.generation,
                      advances(request.operation, after: previous) else { return .refused }
                let global = GlobalSeal(request.priorSeal)
                let priorSlot = withdrawal.sealSlot, eligibility = withdrawal.eligibility
                let plan = slot?.planWithinGate(expected: global, priorVersion: priorSlot, target: seal,
                                                targetVersion: targetSlot, bytes: replacement)
                let proof = RenewalLedger.ActivationProof(priorSlot: priorSlot, targetSlot: targetSlot, eligibility: eligibility,
                                                          slotChange: plan?.change)
                let eligible = eligibilityCheck(owner: request.owner, setup: setup, version: eligibility)
                let active = RenewalLedger.Journal(format: 1, owner: request.owner, operation: request.operation,
                    phase: .active, priorAnchor: prior, priorSeal: request.priorSeal, activeSeal: seal,
                    activationProof: proof)
                guard let bytes = try? RenewalLedger.encode(active) else { return .refused }
                // Preparation reads the slot. Check the owner and eligibility after it, before committing intent.
                guard slot == nil || plan != nil, ledger.gateCurrent, stagesInvalidated(stages),
                      ledger.readWithinGate(request.owner) == .verified(prior, previous),
                      verifiesActivation(request.owner, setup: setup, global: global,
                                         slot: priorSlot, eligibility: eligibility) else { return .refused }
                let intent = RenewalLedger.ActivationIntent(predecessor: prior, target: active, targetBytes: bytes,
                    binding: .binding(active, bytes: bytes), slotChange: plan?.change)

                // Only this successful exact CAS permits the initial, single seal installation.
                guard commitAnchor(.withdrawnClean(prior), .activating(intent), eligible),
                      ledger.gateCurrent, stagesInvalidated(stages),
                      ledger.readProtected(request.owner.uid) == .present(.activating(intent)),
                      ledger.journalSide(predecessor: prior, targetBytes: bytes) == .predecessor,
                      verifiesActivation(request.owner, setup: setup, global: global,
                                         slot: priorSlot, eligibility: eligibility) else { return .uncertain }
                let installed: Bool
                if let slot, let plan {
                    installed = slot.installWithinGate(plan, eligible: eligible) {
                        ledger.gateCurrent && stagesInvalidated(stages)
                            && ledger.readProtected(request.owner.uid) == .present(.activating(intent))
                            && ledger.journalSide(predecessor: prior, targetBytes: bytes) == .predecessor
                            && eligible(evidence())
                    }
                } else {
                    installed = installSeal?(global, priorSlot, seal, targetSlot, replacement, eligible) == true
                }
                guard installed else { return .uncertain }

                return finishActivation(request, seal: seal, stages: stages, intent: intent, recovering: false)
            default:
                return .refused
            }
        }
    }

    /// Checks the existing global replacement independently of activation. Never rewrites a seal or advances the
    /// owner journal, and confirms only storage. Ordinary activation still requires all of its current proofs.
    func reconcileInstalledSlot(_ request: Request, setup: String, replacement: Data) -> SlotReconciliation {
        switch reconcileInstalledSlotOutcome(request, setup: setup, replacement: replacement) {
        case .entered(let result): return result
        case .unavailable, .busy: return .refused
        case .lost: return .uncertain
        }
    }

    func reconcileInstalledSlotOutcome(_ request: Request, setup: String, replacement: Data) -> RenewalGateOutcome<SlotReconciliation> {
        guard let slot, request.expected.owner == request.owner, request.expected.phase == .withdrawn,
              SetupStamp.valid(setup), !replacement.isEmpty else { return .unavailable }
        return ledger.withGate {
            let seal = Seal(owner: request.owner, operation: request.operation, setup: setup, bytes: replacement)
            let stages = StageWithdrawal(owner: request.owner, operation: request.expected.operation)
            guard case .present(.activating(let intent)) = ledger.readProtected(request.owner.uid),
                  intent.valid, intent.pinsMatchJournal, repeats(request, intent.target), intent.target.owner == request.owner,
                  intent.target.activeSeal == seal, let proof = intent.target.activationProof,
                  let change = intent.slotChange else { return .refused }
            let target = RenewalSealSlot.Envelope(format: 1, version: proof.targetSlot, stamp: seal, bytes: replacement)
            let eligible = eligibilityCheck(owner: request.owner, setup: setup, version: proof.eligibility)

            func current() -> Bool {
                ledger.gateCurrent && stagesInvalidated(stages)
                    && ledger.readProtected(request.owner.uid) == .present(.activating(intent))
                    && ledger.journalSide(predecessor: intent.predecessor, targetBytes: intent.targetBytes) == .predecessor
                    && eligible(evidence())
            }
            guard current(), slot.hasPendingTargetWithinGate(change, target: target), current() else { return .refused }
            guard ledger.syncWithinGate(), current(),
                  slot.confirmWithinGate(change, target: target, eligible: eligible, while: current),
                  slot.readWithinGate() == target, current() else { return .uncertain }
            return .confirmed
        }
    }

    private func finishActivation(_ request: Request, seal: Seal, stages: StageWithdrawal,
                                  intent: RenewalLedger.ActivationIntent, recovering: Bool) -> Result {
        guard intent.valid, repeats(request, intent.target), intent.target.owner == request.owner,
              intent.target.activeSeal == seal, let proof = intent.target.activationProof else { return .refused }
        guard intent.pinsMatchJournal else { return .uncertain }
        let eligible = eligibilityCheck(owner: request.owner, setup: seal.setup, version: proof.eligibility)

        func current() -> Bool {
            ledger.gateCurrent && stagesInvalidated(stages) && ledger.readProtected(request.owner.uid) == .present(.activating(intent))
                && verifiesActivation(request.owner, setup: seal.setup, global: .verified(seal),
                                      slot: proof.targetSlot, eligibility: proof.eligibility, pin: intent.slotChange?.target)
        }

        // An exact pending intent alone is insufficient. Verify the actual already-durable target,
        // its slot version from the protected source and current eligibility before touching the journal.
        guard current() else { return .uncertain }
        switch ledger.journalSide(predecessor: intent.predecessor, targetBytes: intent.targetBytes) {
        case .predecessor:
            guard current(), ledger.replaceWithinGate(intent.target, for: request.owner, bytes: intent.targetBytes, while: {
                ledger.journalSide(predecessor: intent.predecessor, targetBytes: intent.targetBytes) == .predecessor && current()
            }) else { return .uncertain }
        case .target:
            guard current(), ledger.syncWithinGate() else { return .uncertain }
        case .neither:
            return .uncertain
        }

        guard ledger.journalSide(predecessor: intent.predecessor, targetBytes: intent.targetBytes) == .target,
              current(), commitAnchor(.activating(intent), .stable(intent.binding), eligible),
              ledger.gateCurrent, stagesInvalidated(stages),
              ledger.readProtected(request.owner.uid) == .present(.stable(intent.binding)),
              ledger.readWithinGate(request.owner) == .verified(intent.binding, intent.target),
              verifiesActivation(request.owner, setup: seal.setup, global: .verified(seal),
                                 slot: proof.targetSlot, eligibility: proof.eligibility, pin: intent.slotChange?.target) else { return .uncertain }
        let receipt = Receipt(owner: request.owner, operation: request.operation, phase: .active)
        return recovering ? .reconciled(receipt) : .committed(receipt)
    }

    private func verifiesActivation(_ owner: Owner, setup: String, global: GlobalSeal, slot: Version,
                                    eligibility: Version, pin: RenewalSealSlot.Pin? = nil) -> Bool {
        guard ledger.gateCurrent else { return false }
        let stored = self.slot?.readWithinGate(matching: pin)
        let latest = evidence()
        guard eligibilityCheck(owner: owner, setup: setup, version: eligibility)(latest) else { return false }
        if self.slot != nil { return stored?.version == slot && stored?.seal == global }
        return latest.globalSeal == global && latest.sealSlotVersion == slot
    }

    private func eligibilityCheck(owner: Owner, setup: String, version: Version) -> EligibilityCheck {
        { [ledger] evidence in
            ledger.gateCurrent && evidence.authenticatedOwner == owner && evidence.engine == .idle
                && evidence.onDemandSuspended && evidence.setup == setup && evidence.eligibilityVersion == version
        }
    }

    private func priorResult(_ outcome: RenewalGateOutcome<Result>) -> Result {
        switch outcome {
        case .entered(let result): return result
        case .unavailable, .busy: return .refused
        case .lost: return .uncertain
        }
    }

    private func advances(_ next: Operation, after journal: RenewalLedger.Journal) -> Bool {
        next.revision > journal.operation.revision && next.nonce != journal.operation.nonce
            && next.nonce != journal.priorAnchor?.operation.nonce
    }

    private func repeats(_ request: Request, _ journal: RenewalLedger.Journal) -> Bool {
        journal.operation == request.operation && journal.priorAnchor == request.expected
            && journal.priorSeal == request.priorSeal
    }

}

/// Dormant versioned slot. Its pin must come from outside the sealed volume being checked.
nonisolated struct RenewalSealSlot: Sendable {
    typealias Version = RenewalLedger.Version
    typealias Seal = RenewalLedger.SealStamp
    typealias GlobalSeal = RenewalTransitions.GlobalSeal
    typealias EligibilityCheck = RenewalTransitions.EligibilityCheck

    struct Envelope: Codable, Equatable, Sendable {
        let format: Int
        let version: Version
        let stamp: Seal?
        let bytes: Data?

        var valid: Bool {
            guard format == 1 else { return false }
            switch (stamp, bytes) {
            case (nil, nil): return true
            case let (.some(stamp), .some(bytes)):
                return !bytes.isEmpty && SetupStamp.valid(stamp.setup)
                    && stamp.content == RenewalLedger.digest(bytes)
            default: return false
            }
        }

        var seal: GlobalSeal { stamp.map(GlobalSeal.verified) ?? .missing }

        func encoded() throws -> Data {
            guard valid else { throw Fail("Invalid renewal seal slot") }
            let encoder = JSONEncoder()
            encoder.outputFormatting = .sortedKeys
            return try encoder.encode(self)
        }
    }

    struct Pin: Codable, Equatable, Sendable {
        let version: Version
        let digest: Data

        init(_ version: Version, bytes: Data) {
            self.version = version
            digest = RenewalLedger.digest(bytes)
        }
    }

    enum Protected: Equatable, Sendable {
        case stable(Pin)
        case pending(prior: Pin, target: Pin)
    }

    struct Change: Codable, Equatable, Sendable {
        let prior: Pin
        let target: Pin

        var pending: Protected { .pending(prior: prior, target: target) }

        fileprivate func matchesVersions(prior: Version, target: Version) -> Bool {
            self.prior.version == prior && self.target.version == target
                && self.prior.digest.count == 32 && self.target.digest.count == 32
        }

        fileprivate func digest(boundTo anchor: RenewalLedger.Anchor) -> Data {
            RenewalLedger.digest(anchor.journalDigest + prior.digest + target.digest)
        }
    }

    fileprivate struct InstallPlan {
        let change: Change
        let priorBytes: Data
        let targetBytes: Data
        let envelope: Envelope
    }

    enum ClearResult: Equatable, Sendable { case cleared, refused, uncertain }

    static let name = "renewal-seal-slot.bin"
    let ledger: RenewalLedger
    let readPin: @Sendable () -> Protected?
    /// Checks the exact pin and fresh eligibility together before writing either pin state.
    let compareAndAdvance: @Sendable (Protected, Protected, EligibilityCheck) -> Bool

    func read() -> Envelope? {
        readOutcome().value ?? nil
    }

    func readOutcome() -> RenewalGateOutcome<Envelope?> {
        ledger.withGate { readWithinGate() }
    }

    /// Vacancy is a pinned record at a new revision. There is no unlink or reset on a failed clear.
    func clear(expected: Envelope, eligible: EligibilityCheck) -> RenewalGateOutcome<ClearResult> {
        ledger.withGate {
            guard let stamp = expected.stamp, let version = expected.version.successor,
                  readWithinGate() == expected,
                  let plan = plan(prior: expected, target: Envelope(format: 1, version: version, stamp: nil, bytes: nil))
            else { return .refused }
            return installWithinGate(plan, eligible: { evidence in
                evidence.authenticatedOwner == stamp.owner && eligible(evidence)
            }) ? .cleared : .uncertain
        }
    }

    /// The caller already holds the global gate. All callbacks are synchronous and non-reentrant.
    func readWithinGate(matching expected: Pin? = nil) -> Envelope? {
        guard ledger.gateCurrent, case .stable(let pin)? = readPin(),
              expected == nil || pin == expected,
              let bytes = readBytes(), let envelope = try? JSONDecoder().decode(Envelope.self, from: bytes),
              envelope.version == pin.version, Pin(envelope.version, bytes: bytes) == pin,
              (try? envelope.encoded()) == bytes, ledger.gateCurrent, readPin() == .stable(pin),
              ledger.gateCurrent else { return nil }
        return envelope
    }

    /// The caller prepares the candidate outside the gate. The fixture's bounded callback must compare its current
    /// owner, scope and attempt and consume the exact attempt atomically. It must not reenter, block or dispatch work.
    /// No result is authority to perform another action. A lost gate after consumption is uncertain, not retryable.
    func consumeSealedAttempt(_ attempt: RenewalLedger.SealedAttempt, bytes: Data,
                              consumeIfCurrent: (RenewalLedger.SealedAttempt) -> Bool) -> RenewalLedger.Consumption {
        switch consumeSealedAttemptOutcome(attempt, bytes: bytes, consumeIfCurrent: consumeIfCurrent) {
        case .entered(let result): return result
        case .unavailable, .busy: return .refused
        case .lost: return .uncertain
        }
    }

    func consumeSealedAttemptOutcome(
        _ attempt: RenewalLedger.SealedAttempt, bytes: Data,
        consumeIfCurrent: (RenewalLedger.SealedAttempt) -> Bool
    ) -> RenewalGateOutcome<RenewalLedger.Consumption> {
        ledger.withGate {
            guard let current = readWithinGate(), let stamp = current.stamp,
                  stamp == attempt.seal, current.version == attempt.slot, current.bytes == bytes,
                  ledger.matchesActiveSealWithinGate(owner: stamp.owner, setup: stamp.setup, seal: stamp,
                                                    bytes: bytes, slotVersion: current.version),
                  readWithinGate() == current, ledger.gateCurrent else { return .refused }
            return consumeIfCurrent(attempt) ? .consumed : .refused
        }
    }

    /// The closure-based fixture uses the same slot write path without a protected recovery binding.
    func installWithinGate(expected: GlobalSeal, priorVersion: Version, target: Seal,
                           targetVersion: Version, bytes: Data, eligible: EligibilityCheck) -> Bool {
        guard let plan = planWithinGate(expected: expected, priorVersion: priorVersion, target: target,
                                        targetVersion: targetVersion, bytes: bytes) else { return false }
        return installWithinGate(plan, eligible: eligible)
    }

    fileprivate func planWithinGate(expected: GlobalSeal, priorVersion: Version, target: Seal,
                                    targetVersion: Version, bytes: Data) -> InstallPlan? {
        guard priorVersion.successor == targetVersion, let prior = readWithinGate(),
              prior.version == priorVersion, prior.seal == expected,
              prior.stamp == nil || prior.stamp?.owner == target.owner else { return nil }
        let next = Envelope(format: 1, version: targetVersion, stamp: target, bytes: bytes)
        return plan(prior: prior, target: next)
    }

    private func plan(prior: Envelope, target: Envelope) -> InstallPlan? {
        guard let oldBytes = try? prior.encoded(), let newBytes = try? target.encoded() else { return nil }
        let change = Change(prior: Pin(prior.version, bytes: oldBytes), target: Pin(target.version, bytes: newBytes))
        return InstallPlan(change: change, priorBytes: oldBytes, targetBytes: newBytes, envelope: target)
    }

    /// Failure after the first CAS leaves the slot unreadable until exact storage reconciliation.
    fileprivate func installWithinGate(_ plan: InstallPlan, eligible: EligibilityCheck,
                                       while current: () -> Bool = { true }) -> Bool {
        let pending = plan.change.pending
        guard ledger.gateCurrent, current(), compareAndAdvance(.stable(plan.change.prior), pending, eligible),
              ledger.gateCurrent, readPin() == pending, readBytes() == plan.priorBytes, current(),
              ledger.gateCurrent, ledger.slotVault.replace(Self.name, with: plan.targetBytes, while: {
                  ledger.gateCurrent && readBytes() == plan.priorBytes && readPin() == pending
                      && current() && ledger.gateCurrent
              }), current(), ledger.syncWithinGate(), current(),
              readBytes() == plan.targetBytes, ledger.gateCurrent, readPin() == pending, current(), ledger.gateCurrent,
              compareAndAdvance(pending, .stable(plan.change.target), eligible), ledger.gateCurrent else { return false }
        return readWithinGate(matching: plan.change.target) == plan.envelope && current()
    }

    fileprivate func hasPendingTargetWithinGate(_ change: Change, target: Envelope) -> Bool {
        guard ledger.gateCurrent, readPin() == change.pending,
              let expected = try? target.encoded(), Pin(target.version, bytes: expected) == change.target,
              readBytes() == expected, readPin() == change.pending else { return false }
        return ledger.gateCurrent
    }

    fileprivate func confirmWithinGate(_ change: Change, target: Envelope, eligible: EligibilityCheck,
                                       while current: () -> Bool) -> Bool {
        hasPendingTargetWithinGate(change, target: target) && current()
            && ledger.gateCurrent && compareAndAdvance(change.pending, .stable(change.target), eligible) && ledger.gateCurrent
    }

    private func readBytes() -> Data? {
        guard ledger.gateCurrent, let bytes = try? ledger.slotVault.open(Self.name),
              ledger.gateCurrent else { return nil }
        return bytes
    }
}

/// One blocking wait on a completion-handler API (macOS applying the tunnel's network settings), with a deadline and an
/// abort. 16 Dec live: a stop that reached the session within ~60 ms of a start left `setTunnelNetworkSettings`'s
/// completion uncalled; the unbounded wait held the extension's engine queue until macOS force-ended the session at
/// 20 s, and every later start and stop queued behind it.
nonisolated final class CompletionWait: Sendable {
    struct Aborted: LocalizedError { var errorDescription: String? { "The tunnel was stopped while it was starting." } }
    struct TimedOut: LocalizedError { var errorDescription: String? { "macOS didn't apply the tunnel's settings in time." } }

    private let done = DispatchSemaphore(value: 0)
    private let result = Mutex<(finished: Bool, error: (any Error)?)>((false, nil))

    /// The completion handler: the first of completion, abort or deadline wins.
    func complete(_ error: (any Error)?) { finish(error) }
    func abort() { finish(Aborted()) }

    private func finish(_ error: (any Error)?) {
        let first = result.withLock { r -> Bool in
            guard !r.finished else { return false }
            r = (true, error)
            return true
        }
        if first { done.signal() }
    }

    func wait(timeout: DispatchTimeInterval) throws {
        if done.wait(timeout: .now() + timeout) == .timedOut { finish(TimedOut()) }
        if let error = result.withLock({ $0.error }) { throw error }
    }

}
