import Foundation
import Synchronization

/// Dormant by design (owner, 17 Dec 2026): the Mac does not retry Disguise by itself; the user reconnects. Nothing in
/// the shipping app calls this.
///
/// Orders the confirmed and post-install checks of one attended retry episode.
@MainActor
struct DisguiseTrial: ~Copyable {
    nonisolated struct ConfirmedCheck: Equatable, Sendable {
        fileprivate let episode: UUID
        fileprivate let sequence: UInt64
        fileprivate let source: PromotionAuthority.ConfirmedGroup
        fileprivate let began: ContinuousClock.Instant
        private let dispatch = Dispatch()
        var tag: String { source.tag }

        private final class Dispatch: Sendable, Equatable {
            let sent = Mutex(false)
            static func == (lhs: Dispatch, rhs: Dispatch) -> Bool { lhs === rhs }
        }

        fileprivate init(episode: UUID, sequence: UInt64, source: PromotionAuthority.ConfirmedGroup) {
            self.episode = episode
            self.sequence = sequence
            self.source = source
            began = .now
        }

        #if UNBRAID_TESTS
        func probeForTesting(_ send: () async -> Bool?) async -> ProbeResult? {
            await runProbe { _ in await send() }
        }
        #else
        func probe() async -> ProbeResult? {
            await runProbe { target in
                await Health.reachable(tag, probe: (target.port, target.password), dns: target.dns)
            }
        }
        #endif

        private func runProbe(_ send: (PromotionAuthority.ProbeTarget) async -> Bool?) async -> ProbeResult? {
            guard !Task.isCancelled, let target = source.probe, dispatch.sent.withLock({ sent in
                guard !sent else { return false }
                sent = true
                return true
            }) else { return nil }
            let started = ContinuousClock.now
            let reachable = await send(target)
            let ended = ContinuousClock.now
            guard !Task.isCancelled else { return nil }
            return ProbeResult(check: self, started: started, ended: ended, reachable: reachable)
        }
    }

    nonisolated struct ProbeResult: Sendable {
        fileprivate let check: ConfirmedCheck
        fileprivate let started: ContinuousClock.Instant
        fileprivate let ended: ContinuousClock.Instant
        fileprivate let reachable: Bool?
    }

    nonisolated struct Proposal: Equatable, Sendable {
        fileprivate let check: ConfirmedCheck
        fileprivate let ended: ContinuousClock.Instant
        var routes: Set<String> { check.source.routes }
    }

    nonisolated struct InstallTicket: Equatable, Sendable {
        fileprivate let proposal: Proposal
        fileprivate let reservation: TrialLedger.Reservation?
        var candidate: Mullvad.SsIngress? { reservation?.candidate }
    }

    nonisolated enum InstallOutcome: Equatable { case ignored, aborted, installed }

    nonisolated struct TrialCheck: Equatable, Sendable {
        fileprivate let check: ConfirmedCheck
        #if UNBRAID_TESTS
        func probeForTesting(_ send: () async -> Bool?) async -> ProbeResult? {
            await check.probeForTesting(send)
        }
        #else
        func probe() async -> ProbeResult? { await check.probe() }
        #endif
    }

    nonisolated struct PromotionStage: Equatable, Sendable {
        let ticket: InstallTicket
        let run: Staging.TrialRun
        fileprivate let check: ConfirmedCheck
        fileprivate let deadline: ContinuousClock.Instant
        var isFresh: Bool { .now <= deadline }
    }

    // Retry keeps the trial installed. Trial-ended outcomes require no further checks for this trial.
    nonisolated enum TrialCheckStart: Equatable { case retry, trialEnded, started(TrialCheck) }
    nonisolated enum TrialResolution: Equatable { case retry, trialEnded, restorePrevious, staged(PromotionStage) }
    nonisolated enum PromotionOutcome: Equatable { case promoted, retry, trialEnded, restorePrevious, unknown }
    nonisolated enum PublishReply: Equatable { case promoted, rejected, restorePrevious, unknown }

    @MainActor
    protocol TrialAuthority: AnyObject {
        /// Apply only while the live intent, publication, path, exact run and group still authorize the ticket.
        func withCurrent<T>(_ ticket: InstallTicket, run: Staging.TrialRun,
                            _ effect: (MullvadRecovery.FailureHistory.Key) -> T) -> T?

        /// Recheck authority and the deadline at the final compare-and-publish. Request restoration
        /// if the trial is still current and cancellation or expiry stops publication. Report a
        /// lost acknowledgement as unknown, even if the caller is now cancelled.
        func publish(_ stage: PromotionStage) -> PublishReply
    }

    private let episode = UUID()
    private let authority: PromotionAuthority
    private let routes: Set<String>
    private let maxAge: Duration
    private var sequence: UInt64 = 0
    private var highWater: UInt64 = 0
    private var outstanding: Set<UInt64> = []
    private var proposal: Proposal?
    private var installing = false
    private var pendingInstall: (ticket: InstallTicket, ledger: TrialLedger)?
    private var installedTrial: (ticket: InstallTicket, run: Staging.TrialRun, ledger: TrialLedger)?
    private var stage: PromotionStage?
    // The extension does not yet return authenticated evidence for an installed trial.
    private var trialAuthority: (any TrialAuthority)?

    init(authority: PromotionAuthority, routes: Set<String>, maxAge: Duration = .seconds(30)) {
        self.authority = authority
        self.routes = routes
        self.maxAge = maxAge
    }

    #if UNBRAID_TESTS
    init(authority: PromotionAuthority, routes: Set<String>, maxAge: Duration = .seconds(30),
         trialAuthorityForTesting: any TrialAuthority) {
        self.init(authority: authority, routes: routes, maxAge: maxAge)
        trialAuthority = trialAuthorityForTesting
    }

    var hasInstalledTrialForTesting: Bool { installedTrial != nil }
    var hasPromotionStageForTesting: Bool { stage != nil }
    #endif

    /// Issue before probing. Even a pending newer check makes an earlier proposal ineligible.
    mutating func beginConfirmedCheck() async -> ConfirmedCheck? {
        guard !installing, outstanding.count < 4, sequence < UInt64.max,
              let source = await authority.read(routes: routes), !Task.isCancelled else { return nil }
        sequence += 1
        proposal = nil
        outstanding.insert(sequence)
        return .init(episode: episode, sequence: sequence, source: source)
    }

    /// The check sends one shared probe through its verified tag on behalf of exactly its group.
    mutating func resolveConfirmed(_ check: ConfirmedCheck, result: ProbeResult) async -> Proposal? {
        guard result.check == check, consume(check), outstanding.isEmpty, result.reachable == false,
              check.began <= result.started, result.started <= result.ended,
              check.source == (await authority.read(routes: routes)), !Task.isCancelled else { return nil }
        let now = ContinuousClock.now
        guard result.ended <= now, result.ended.duration(to: now) <= maxAge else { return nil }
        let next = Proposal(check: check, ended: result.ended)
        proposal = next
        return next
    }

    mutating func abandon(_ check: ConfirmedCheck) {
        _ = consume(check)
    }

    #if UNBRAID_TESTS
    mutating func beginInstall(_ requested: Proposal) async -> InstallTicket? {
        guard await takeInstallProposal(requested) else { return nil }
        installing = true
        return InstallTicket(proposal: requested, reservation: nil)
    }

    mutating func beginInstall(_ requested: Proposal, using ledger: TrialLedger, request: TrialLedger.Request)
        async -> InstallTicket? {
        guard await takeInstallProposal(requested) else { return nil }
        return reserveInstall(requested, using: ledger, request: request)
    }
    #endif

    /// The adapter supplies the installed input, stamp and dead tags from HealthSchedule.finish
    /// for the same confirmed baseline. The proposal still needs a fresh verified failure.
    mutating func beginInstall(_ requested: Proposal, using ledger: TrialLedger, baseline: Compiler.Input,
                               catalogue: Mullvad.RelayList, before: InstallStamp, deadTags: Set<String>)
        async -> InstallTicket? {
        guard await takeInstallProposal(requested), deadTags.contains(requested.check.tag),
              let request = Self.retryRequest(routes: requested.routes, baseline: baseline,
                                              catalogue: catalogue, before: before) else { return nil }
        return reserveInstall(requested, using: ledger, request: request)
    }

    private static func retryRequest(routes: Set<String>, baseline: Compiler.Input,
                                     catalogue: Mullvad.RelayList, before: InstallStamp) -> TrialLedger.Request? {
        guard baseline.setup.disguiseMode("mullvad") == .shadowsocks,
              baseline.blocked.isDisjoint(with: routes) else { return nil }
        let members = baseline.setup.activeRoutes(tailnet: baseline.websiteDomain).filter { routes.contains($0.id) }
        guard Set(members.map(\.id)) == routes, let pinned = members.first(where: { $0.loc.pinned != nil }),
              case .wg(let server, let peer, _, _)? = baseline.links[pinned.id], peer.hasUsableSsHop,
              members.allSatisfy({ route in
                  guard route.loc.provider == "mullvad", !route.imported, !route.keyless,
                        route.via == nil, !route.viaNative,
                        case .wg(let memberServer, let memberPeer, _, _)? = baseline.links[route.id],
                        memberServer == server, memberPeer == peer else { return false }
                  guard let pin = route.loc.pinned else { return true }
                  return pin.host == server.host || pin.ip == server.ip
              }) else { return nil }
        let candidates = Mullvad.ssRetryCandidates(for: server, in: catalogue)
        return .init(peer: peer, candidates: candidates, before: before)
    }

    private mutating func reserveInstall(_ requested: Proposal, using ledger: TrialLedger, request: TrialLedger.Request)
        -> InstallTicket? {
        guard let reservation = ledger.reserve(request) else { return nil }
        let ticket = InstallTicket(proposal: requested, reservation: reservation)
        pendingInstall = (ticket, ledger)
        installing = true
        return ticket
    }

    /// Apply the still-current, ticket-bound install receipt. The install adapter supplies
    /// only members proved to run the exact trial configuration and to be unblocked.
    mutating func didInstall(_ ticket: InstallTicket, stamp: InstallStamp, matchingRoutes: Set<String>) -> InstallOutcome {
        guard let pendingInstall, pendingInstall.ticket == ticket, let reservation = ticket.reservation else {
            return .ignored
        }
        self.pendingInstall = nil
        let hasMatch = !matchingRoutes.isEmpty && matchingRoutes.isSubset(of: ticket.proposal.routes)
        let spent = pendingInstall.ledger.finish(reservation, stamp: hasMatch ? stamp : nil)
        // A full install still blocks baseline checks while it awaits post-install health.
        installing = spent && matchingRoutes == ticket.proposal.routes
        return installing ? .installed : .aborted
    }

    mutating func interruptInstall(_ ticket: InstallTicket) {
        if installedTrial?.ticket == ticket { endTrial(); return }
        guard let pendingInstall, pendingInstall.ticket == ticket, let reservation = ticket.reservation else { return }
        self.pendingInstall = nil
        _ = pendingInstall.ledger.finish(reservation, stamp: nil)
        installing = false
    }

    /// Keep the native ticket for post-install checks only after a complete, budgeted install.
    mutating func didInstall(_ ticket: InstallTicket, run: Staging.TrialRun, matchingRoutes: Set<String>) -> InstallOutcome {
        guard let pendingInstall, pendingInstall.ticket == ticket else { return .ignored }
        if let outcome = trialAuthority?.withCurrent(ticket, run: run, { _ in
            let outcome = didInstall(ticket, stamp: run.stamp, matchingRoutes: matchingRoutes)
            if outcome == .installed { installedTrial = (ticket, run, pendingInstall.ledger) }
            return outcome
        }) { return outcome }
        interruptInstall(ticket)
        return .aborted
    }

    mutating func beginTrialCheck() -> TrialCheckStart {
        guard let live = installedTrial else { return .trialEnded }
        guard !Task.isCancelled, outstanding.count < 4, sequence < UInt64.max else { return .retry }
        guard let check = trialAuthority?.withCurrent(live.ticket, run: live.run, { _ in
            stage = nil
            sequence += 1
            outstanding.insert(sequence)
            return TrialCheck(check: .init(episode: episode, sequence: sequence, source: live.ticket.proposal.check.source))
        }) else { endTrial(); return .trialEnded }
        return .started(check)
    }

    mutating func abandon(_ check: TrialCheck) {
        _ = consume(check.check)
    }

    mutating func resolveTrial(_ trialCheck: TrialCheck, result: ProbeResult,
                               history: inout MullvadRecovery.FailureHistory) -> TrialResolution {
        let check = trialCheck.check
        guard let live = installedTrial else { return .trialEnded }
        // The outstanding local check owns its slot even when the answer is malformed.
        guard consume(check), result.check == check, outstanding.isEmpty, !Task.isCancelled else { return .retry }
        guard let resolution = trialAuthority?.withCurrent(live.ticket, run: live.run, { key -> TrialResolution in
            let now = ContinuousClock.now
            guard key.hop == live.ticket.candidate, let reachable = result.reachable,
                  check.began <= result.started, result.started <= result.ended,
                  result.ended <= now, result.ended.duration(to: now) <= maxAge else { return .retry }
            // The authorized tag probe covers exactly the members of the installed trial.
            guard reachable else {
                history.noteFailure(key, now: now)
                endTrial()
                return .restorePrevious
            }
            history.clear(key)
            let next = PromotionStage(ticket: live.ticket, run: live.run, check: check, deadline: result.ended + maxAge)
            stage = next
            return .staged(next)
        }) else { endTrial(); return .trialEnded }
        return resolution
    }

    mutating func promote(_ requested: PromotionStage) -> PromotionOutcome {
        guard let live = installedTrial else { return .trialEnded }
        guard let trialAuthority, trialAuthority.withCurrent(live.ticket, run: live.run, { _ in true }) == true else {
            endTrial()
            return .trialEnded
        }
        guard requested == stage, outstanding.isEmpty, highWater == requested.check.sequence else { return .retry }
        endTrial()
        guard !Task.isCancelled, requested.isFresh else { return .restorePrevious }
        switch trialAuthority.publish(requested) {
        case .promoted:
            if let reservation = live.ticket.reservation { live.ledger.promoted(reservation) }
            return .promoted
        case .rejected:
            // A busy or refused publication still needs restoration while this exact run is current.
            return trialAuthority.withCurrent(live.ticket, run: live.run, { _ in true }) == true
                ? .restorePrevious : .trialEnded
        case .restorePrevious: return .restorePrevious
        case .unknown: return .unknown
        }
    }

    private mutating func endTrial() {
        installedTrial = nil
        stage = nil
        outstanding.removeAll()
        installing = false
    }

    private mutating func takeInstallProposal(_ requested: Proposal) async -> Bool {
        guard requested == proposal else { return false }
        proposal = nil
        return requested.check.source == (await authority.read(routes: routes)) && !Task.isCancelled
            && requested.ended.duration(to: .now) <= maxAge
    }

    private mutating func consume(_ check: ConfirmedCheck) -> Bool {
        guard check.episode == episode, check.sequence > highWater,
              outstanding.contains(check.sequence) else { return false }
        highWater = check.sequence
        outstanding = outstanding.filter { $0 > highWater }
        return true
    }
}
