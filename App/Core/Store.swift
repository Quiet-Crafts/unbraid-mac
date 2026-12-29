import CryptoKit
import Darwin
import Foundation
import Observation
import Security
import Synchronization

nonisolated enum UnsupportedSetupTexts {
    static let title = "unbraid can’t use these settings"
    static let explanation = "This version can’t apply the saved DNS rules. Your settings haven’t changed. To connect, use a version that can read them or start fresh."
    static let consequence = "Starting fresh replaces your routes, app choices and profiles on this Mac. You stay signed in to your providers."
    static let confirmation = "unbraid saves a copy of your settings before replacing your routes, app choices and profiles on this Mac. You stay signed in to your providers."
    static let announcement = title + ". " + explanation + " " + consequence
    static let changed = "Your saved settings changed. Quit and reopen unbraid to check them again."
    static let copyFailed = "unbraid couldn’t keep a copy of your settings. Your settings haven’t changed."
}

/// A process-local, single-use grant for an authenticated pair of saved Store files.
nonisolated final class CommitReceipt: Sendable {
    struct Identity: Codable, Equatable, Sendable {
        let storeID: UUID
        let revision: UInt64
        let accountIncarnation: UUID
    }

    fileprivate let identity: Identity

    fileprivate init(_ identity: Identity) { self.identity = identity }
}

/// The local part of full sign-out. Quit can cut short the extension reply without cancelling the stop or file deletion.
@MainActor
struct SignOutAllLocalWork<Cleanup: Sendable> {
    private let logout: Task<Bool?, Never>
    let result: Task<(Bool?, Cleanup), Never>

    init(leaveTailnet: @escaping @MainActor () async -> Bool?, stop: @escaping @MainActor () async -> Void,
         forget: @escaping @MainActor () async -> Cleanup) {
        let logout = Task { await leaveTailnet() }
        self.logout = logout
        result = Task {
            let loggedOut = await logout.value
            await stop()
            return (loggedOut, await forget())
        }
    }

    func settleForQuit() async {
        logout.cancel()
        _ = await result.value
    }
}

/// Everything unbraid persists. Secrets (setup, provider accounts, cached tunnels) are sealed files in Application
/// Support; server catalogues are plain JSON; small flags live in UserDefaults.
@MainActor @Observable
final class Store {
    static let shared = Store()

    private let dir: URL
    private let vault: Sealed
    private let defaults: UserDefaults
    private let netbirdSupported: Bool
    // Supplied only with a provisioned, pinned sidecar. Production has no publication session yet.
    private let publicationLock: PublicationLock?

    /// What the user configured. Sealed: it can hold imported WireGuard private keys and a Tailscale auth key.
    /// Changes that can affect the engine renew `setupStamp` before writing the setup.
    private(set) var setup: Setup {
        willSet {
            receiptEdit += 1
            pendingTailscaleKeyWrite?.noteSetupEdit()
        }
        didSet {
            pendingTailscaleKeyWrite?.noteBinding(setup.home)
            let binding = PendingTailscaleKeyWrite.Binding(setup.home)
            if binding != PendingTailscaleKeyWrite.Binding(oldValue.home) {
                tailscaleCredentialIdentity += 1
                tailscaleTimerIdentity += 1
                // Removing a retained key from the same enrolled node leaves its DNS watch valid.
                var previous = oldValue.home
                if previous.tsEnrolled != nil, setup.home.tsAuthKey == nil { previous.tsAuthKey = nil }
                if binding != PendingTailscaleKeyWrite.Binding(previous) { tailnetDNSIdentity += 1 }
                issuedTailscaleKey = nil
                invalidateTailscaleSubmission()
            }
            // Recovering the actual setup from a stand-in doesn't change accounts on disk.
            if !held.contains("setup.bin"), setup.home.nbAccount != oldValue.home.nbAccount { clearNetbirdMap() }
            if setup.operationalTailscaleName != oldValue.operationalTailscaleName { renewStamp() }
        }
    }

    /// Names the setup as it is now (`SetupStamp`): a new random id whenever it changes (and for a change outside it that
    /// a sealed copy must not outlive, `renewStamp`). The extension starts a sealed copy unattended only while it carries
    /// the latest one it was told (`Connection.noteSetup`). Not secret.
    var setupStamp: String {
        // The account rename can survive an exit before the main actor learns of it.
        // Bind the seal to what actually loaded, even after the receipt has been removed.
        // Only the random setup seed goes into preferences.
        let bindings = KeyRenewal.Provider.allCases.compactMap { provider in
            accounts[provider.rawValue].map { provider.rawValue + ":" + Running.fingerprint($0) }
        }
        let seed = setupSeed
        return bindings.isEmpty ? seed : Running.fingerprint(seed + "|" + bindings.joined(separator: "|"))
    }

    private var setupSeed: String {
        if let s = defaults.string(forKey: "setupStamp"), SetupStamp.valid(s) { return s }
        let s = UUID().uuidString
        defaults.set(s, forKey: "setupStamp")
        return s
    }
    /// Told (on the main actor) whenever the stamp is renewed; the connection sets it.
    @ObservationIgnored var onStamp: (@MainActor () -> Void)?

    /// A new stamp: every sealed copy made before it stops being started unattended once the extension is told.
    func renewStamp() {
        defaults.set(UUID().uuidString, forKey: "setupStamp")
        onStamp?()
    }
    /// Signed-in providers: provider id → the opaque account blob its `signIn` returned.
    private(set) var accounts: [String: String] {
        willSet {
            receiptEdit += 1
            let old = accounts["mullvad"], next = newValue["mullvad"]
            let unchanged = next.map { old?.utf8.elementsEqual($0.utf8) == true } ?? (old == nil)
            if !unchanged { receiptIncarnation = UUID() }
        }
        didSet {
            // Rotate the seed on removal too, so reverting to an earlier account
            // cannot bring its seal back. Compare exact bytes, as the engine does.
            for provider in KeyRenewal.Provider.allCases {
                let key = provider.rawValue
                if oldValue[key].map(Running.fingerprint) != accounts[key].map(Running.fingerprint) {
                    renewStamp()
                    break
                }
            }
        }
    }
    /// Set when a change applied but couldn't be written: it would be gone after a restart, so the UI says so.
    var unsaved: Bool { setupUnsaved || accountsUnsaved }
    var unsavedDismissed = false
    private var setupUnsaved = false
    /// The latest setup has been read from or written to its sealed file. Widgets use this while the VPN is idle.
    private(set) var widgetSetupReady = false
    private var accountsUnsaved = false
    @ObservationIgnored private var saveVersions: [String: Int] = [:]
    /// Sealed files that exist but couldn't be opened because the keychain couldn't be read at launch, or that won't
    /// open and couldn't be kept as ".bad". Never written over (an empty setup would replace the real one); read again
    /// once the key is available, and they replace what is in memory, which was never saved.
    private var held: Set<String> = []
    /// The saved setup contains a newer format or unsupported DNS policy. Leave it in place and never connect with
    /// the stand-in. An explicit Start Fresh preserves a verified copy before replacement.
    nonisolated enum SetupReadBlock: Equatable, Sendable {
        case newer(format: Int)
        case unsupportedDNSRules
    }

    nonisolated struct UnsupportedSetupReset: Equatable, Sendable {
        fileprivate let observation = UUID()
        fileprivate let digest: Data
    }

    enum StartFreshResult: Equatable { case started, changed, copyFailed }

    private nonisolated struct SetupBlockObservation {
        let reason: SetupReadBlock
        var unsupportedReset: UnsupportedSetupReset? = nil
    }

    private var setupBlock: SetupBlockObservation?
    var setupReadBlock: SetupReadBlock? { setupBlock?.reason }
    var unsupportedSetupReset: UnsupportedSetupReset? { setupBlock?.unsupportedReset }
    /// An unsupported observation loses its reset receipt only after an authenticated mismatch.
    var unsupportedSetupChanged: Bool { setupReadBlock == .unsupportedDNSRules && unsupportedSetupReset == nil }
    var newerSetup: Bool { setupReadBlock != nil }
    /// Credential files a Sign Out of Everything couldn't delete yet: retried at every launch, never read back. One
    /// written again since holds new data (its old contents are gone with the replace) and leaves the list.
    @ObservationIgnored private var forgetting: Set<String> = []
    @ObservationIgnored private var forgetAllRequested = false
    /// Bumped by Sign Out of Everything: only writes made after it may take their file off `forgetting`.
    @ObservationIgnored private var forgetEpoch = 0
    @ObservationIgnored private var linksOwed = false
    @ObservationIgnored private var linksVersion = 0

    init(dir: URL = URL.applicationSupportDirectory.appending(path: "unbraid"), vault: Sealed? = nil,
         defaults: UserDefaults = .standard, publicationLock: PublicationLock? = nil, netbirdSupported: Bool = Setup.netbirdSupported) {
        let vault = vault ?? Sealed(dir: dir)
        self.netbirdSupported = netbirdSupported
        self.dir = dir
        self.vault = vault
        self.defaults = defaults
        self.publicationLock = publicationLock
        Self.oweRetiring(defaults)
        _ = Sealed.sweepTemps(dir)
        if defaults.bool(forKey: "linksCleanupPending") {
            let remaining = Self.delete(dir, ["links.bin"])
            if remaining.isEmpty { defaults.removeObject(forKey: "linksCleanupPending") }
            linksOwed = !remaining.isEmpty
        }
        // A Sign Out of Everything whose deletion didn't finish: finish it before anything is read back, and never read
        // back what still couldn't be deleted.
        let pending = Self.pending(defaults)
        let left = pending.isEmpty ? [] : Self.beforeCredentialWrite(publicationLock, or: pending) {
            Self.delete(dir, pending)
        }
        // A full deletion (Sign Out of Everything) interrupted by a quit also owes the saved proxy passwords, which live
        // in the keychain rather than in those files (`forgetAll`).
        if Self.isFullDeletion(pending) { _ = Self.beforeCredentialWrite(publicationLock, or: false) { Socks5Secrets.remove(nil) } }
        Self.persist(left, defaults)
        // Asked once: a keychain that answers only after the reads below must not leave stand-ins unprotected.
        let keyed = vault.keyAvailable
        let readable = { (name: String) in !left.contains(name) }
        var unkept: Set<String> = []
        var blocked: SetupBlockObservation?
        // Only a Mac without a saved setup is new: one that can't be read held someone's choices.
        let new = !FileManager.default.fileExists(atPath: dir.appending(path: "setup.bin").path)
        let loaded = readable("setup.bin") ? Self.load(vault, "setup.bin", Setup.self, dir, keyed: keyed, unkept: &unkept,
                                                       blocked: &blocked, netbirdSupported: netbirdSupported) : nil
        setupBlock = blocked
        var s = loaded.map(Backup.linked) ?? Setup(pristine: new)
        if loaded != nil, s.profileSalt == nil { s.profileSalt = UUID().uuidString }
        setup = s
        widgetSetupReady = loaded != nil
        accounts = readable("accounts.bin") ? Self.load(vault, "accounts.bin", [String: String].self, dir, keyed: keyed, unkept: &unkept) ?? [:] : [:]
        forgetting = left
        // Files still awaiting deletion are never held for reading back later either.
        if !keyed {
            held = Set(["setup.bin", "accounts.bin"].filter { readable($0) && FileManager.default.fileExists(atPath: dir.appending(path: $0).path) })
        } else { held = unkept }
        // A setup with apps already assigned was made after the disclosure (or before the gate existed).
        disclosed = defaults.bool(forKey: "disclosed") || !s.apps.isEmpty
        // Noted once per launch: when unbraid was first opened, for the support card's first-week rule.
        let kept = NudgeState.load(defaults), noted = Nudges.installed(kept, now: .now)
        nudge = noted
        if noted != kept { noted.save(defaults) }
        if loaded != nil, loaded?.profileSalt == nil || loaded != setup { save("setup", setup) }
        // Kept in plain defaults before it moved into the sealed setup: Tailscale's own domain carries over, any other is
        // asked about again (a file any process running as the user can write is no one's consent).
        if held.isEmpty, !newerSetup, let legacy = defaults.string(forKey: "tsSuffix") {
            if s.home.tsSuffix == nil, let t = Compiler.tsSuffix(legacy), Compiler.officialTs(s.home), Compiler.tsSuffixIsTailscales(t) { update { $0.home.tsSuffix = t } }
            defaults.removeObject(forKey: "tsSuffix")
        }
        loadNetworks(keyed: keyed, readable: readable("networks.bin"))
        loadTsAccounts(keyed: keyed)
    }

    // A busy or unavailable gate leaves the write pending. If the gate is lost after the
    // callback ran, preserve the actual write result. The old handoff can no longer publish.
    fileprivate nonisolated static func beforeCredentialWrite<T>(_ lock: PublicationLock?, or refused: T, _ write: () -> T) -> T {
        guard let lock else { return write() }
        var result = refused
        _ = lock.invalidate { _ in result = write() }
        return result
    }

    // Withdraw early when possible. The durable write must still acquire the gate, including
    // after contention or when a new permit was prepared while the write was queued.
    private func withdrawPublication() {
        _ = publicationLock?.invalidate { _ in }
    }

    func update(_ f: (inout Setup) -> Void) {
        // The real files first, if they can be opened now: the change then applies to them, never to the stand-in.
        reloadHeld()
        var s = Self.edited(setup, f)
        guard s != setup || s.profileSalt != setup.profileSalt || s.pristine != setup.pristine else { return }
        if s.profileSalt == nil { s.profileSalt = UUID().uuidString }
        withdrawPublication()
        setup = s
        // A keychain hiccup must not lose the change in memory; the next change writes again.
        save("setup", s)
    }

    func editProfile(_ old: String, to name: String?) -> Bool {
        reloadHeld()
        guard !setupStandIn, !tsAccountsHeld, !forgetAllRequested,
              setup.profiles.contains(where: { $0.name == old }) else { return false }
        if let name, setup.profileName(name, except: old) != name { return false }
        if name == old { return true }
        if let name {
            var accounts = tsAccounts
            if accounts.stageProfileRename(old, to: name), !saveTsAccounts(accounts) { return false }
        }
        // The old name's parked choices go once the setup without it is on disk: a crash before that finds them under
        // whichever name the saved setup has. Not when a profile took the name again meanwhile.
        afterSave("setup") { [weak self] in
            guard let self, !setup.profiles.contains(where: { $0.name == old }) else { return }
            var accounts = tsAccounts
            if accounts.editProfile(old, to: nil) { _ = saveTsAccounts(accounts) }
        }
        update { s in
            if let name { s.rename(old, name) }
            else { s.forget(old) }
        }
        return true
    }

    /// Queue the app's credential clear for the normal quit drain even while the remote logout waits.
    func clearTailscaleSignOutCredentials() {
        update {
            $0.home.tsAuthKey = nil
            $0.home.tsEnrolled = nil
        }
    }

    /// A setup after a change. Whatever made it (a setting, an import, an undo), a block never runs without the kill switch:
    /// turning it off while an app is blocked keeps the level it had (Internet and home network stays that, not Internet,
    /// which would let blocked apps reach the home network), and only a kill switch that was already off comes on at the
    /// Internet level.
    nonisolated static func edited(_ setup: Setup, _ f: (inout Setup) -> Void) -> Setup {
        var s = setup
        f(&s)
        if s.home.tsAccount == setup.home.tsAccount, s.home.tsDns != nil {
            let hasNewKey = s.home.tsAuthKey.map { setup.home.tsAuthKey?.utf8.elementsEqual($0.utf8) != true } ?? false
            if hasNewKey || !TsLogin.sameServer(setup.home.tsControlUrl, s.home.tsControlUrl) {
                s.home.tsDns = nil
            }
        }
        if let filter = s.home.nbFilter, !s.home.netbird || !s.home.netbirdReady || filter != s.prefs.filter.server?.address {
            s.home.nbFilter = nil
        }
        // Trusted for one home tunnel: another one, or none, starts untrusted.
        if s.home.pauseOnWifi != nil, s.home.wg?.publicKey != setup.home.wg?.publicKey { s.home.pauseOnWifi = nil }
        if s.apps.values.contains(BLOCK), s.prefs.killLevel == .off, setup.prefs.killLevel != .off { s.prefs.killLevel = setup.prefs.killLevel }
        s.requireKillSwitchForBlocks()
        s.profiles = s.saved
        if s.routes != setup.routes || s.defaultRoute != setup.defaultRoute || s.apps != setup.apps || s.sites != setup.sites
            || s.profiles != setup.profiles || s.profile != setup.profile { s.pristine = false }
        return s
    }

    /// One incarnation per sign-in, even when a provider returns the same session twice.
    @ObservationIgnored private var renewalIDs: [KeyRenewal.Provider: KeyRenewal.Episode] = [:]
    @ObservationIgnored private var signingOutRenewals: Set<KeyRenewal.Provider> = []

    @ObservationIgnored private var reservations: [KeyRenewal.Provider: KeyRenewal.Reservation] = [:]
    @ObservationIgnored private var preparations: [KeyRenewal.Provider: (KeyRenewal.Context, KeyRenewal)] = [:]

    #if UNBRAID_TESTS
    func hasRenewalReservationForTesting(_ provider: KeyRenewal.Provider) -> Bool {
        reservations[provider] != nil
    }
    #endif

    // Automatic removal can only retire this sign-in's acknowledged chain. Explicit
    // IVPN sign-out can also verify an inherited receipt against the saved account.
    @ObservationIgnored private var localReceipts: [KeyRenewal.Provider: KeyRenewal] = [:]
    @ObservationIgnored private var departures: [KeyRenewal.Provider: KeyRenewal.Departure] = [:]

    func renewalOwner(_ provider: KeyRenewal.Provider) -> KeyRenewal.Owner? {
        guard !signingOutRenewals.contains(provider), !setupStandIn, !accountsUnsaved, !forgetting.contains("accounts.bin"),
              !forgetting.contains(provider.file), let account = accounts[provider.rawValue] else { return nil }
        if renewalIDs[provider] == nil { renewalIDs[provider] = KeyRenewal.Episode() }
        guard let id = renewalIDs[provider] else { return nil }
        return .init(provider: provider, source: Running.fingerprint(account), incarnation: id)
    }

    private func renewalContext(_ owner: KeyRenewal.Owner, _ engine: [Int]) -> KeyRenewal.Context? {
        guard !Task.isCancelled, renewalOwner(owner.provider) == owner else { return nil }
        return .init(owner: owner, stamp: setupStamp, version: saveVersions["accounts"], erase: forgetEpoch, engine: engine)
    }

    /// Claim before yielding. The same account can sign in again while a file operation is queued.
    func reserveRenewal(_ owner: KeyRenewal.Owner, expecting record: KeyRenewal?, engine: [Int]) -> KeyRenewal.Reservation? {
        guard reservations[owner.provider] == nil, let context = renewalContext(owner, engine),
              record == nil || record?.provider == owner.provider else { return nil }
        let claim = KeyRenewal.Reservation(context: context, expected: record)
        reservations[owner.provider] = claim
        return claim
    }

    func releaseRenewal(_ claim: KeyRenewal.Reservation) {
        let provider = claim.context.owner.provider
        if reservations[provider] == claim { reservations[provider] = nil }
    }

    private func current(_ claim: KeyRenewal.Reservation, _ engine: [Int]) -> Bool {
        let owner = claim.context.owner
        // Checking the context reads setupStamp, which can create a missing seed.
        return reservations[owner.provider] == claim && engine == claim.context.engine
            && renewalContext(owner, engine) == claim.context
    }

    /// Read-only facts about saved renewal evidence. A caller must establish authority separately.
    /// No connection queue is held during the read. The caller supplies its current eligibility.
    func observeRenewal(_ owner: KeyRenewal.Owner, expecting note: KeyRenewal? = nil,
                        air: AirCleanup, admission: @MainActor () -> KeyRenewal.Admission?) async -> KeyRenewal.Fact {
        func eligible() -> KeyRenewal.Admission? {
            // Reading pause can rebase its deadline. Observation must not change any saved value.
            guard !Task.isCancelled, !unsaved, !extensionWipePending,
                  defaults.dictionary(forKey: "pause")?["active"] as? Bool != true,
                  let seed = defaults.string(forKey: "setupStamp"), SetupStamp.valid(seed) else { return nil }
            return admission()
        }
        guard let entry = eligible(),
              let claim = reserveRenewal(owner, expecting: note, engine: entry.epoch) else { return .unavailable }
        defer { releaseRenewal(claim) }
        func valid() -> Bool { eligible() == entry && current(claim, entry.epoch) }
        var hold: AirCleanup.Claim?
        if owner.provider == .airvpn {
            guard let blob = accounts[owner.provider.rawValue], let account = try? AirVpn().keyAccount(blob),
                  account.ownDevice == true, let key = account.apiKey, let id = account.deviceId,
                  key.wholeMatch(of: /[0-9a-fA-F]{64}/) != nil,
                  !id.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return .unavailable }
            hold = await air.reserveRenewal(.init(key: key, id: id))
            guard hold != nil else { return valid() ? .unavailable : .superseded }
        }
        var fact = KeyRenewal.Fact.superseded
        if valid() {
            fact = await reconcileRenewal(claim) { eligible()?.epoch ?? [] }
            if !valid() { fact = .superseded }
        }
        if let hold, !(await air.releaseRenewal(hold)) { return .superseded }
        return valid() ? fact : .superseded
    }

    /// Facts for this claim only. Even a matching receipt from a previous launch cannot start a request.
    func reconcileRenewal(_ claim: KeyRenewal.Reservation, engine: @MainActor () -> [Int]) async -> KeyRenewal.Fact {
        guard current(claim, engine()) else { return .superseded }
        let owner = claim.context.owner
        let result = await renewalFile(owner, .inspect)
        guard current(claim, engine()) else { return .superseded }
        switch result {
        case .unavailable: return .unavailable
        case .missing: return claim.expected == nil ? .absent : .superseded
        case .pending(let note):
            guard claim.expected == nil || claim.expected == note else { return .superseded }
            if note.phase == .ready {
                return note.replacement.map(Running.fingerprint) == owner.source ? .installed(note) : .ready(note)
            }
            if let (context, prepared) = preparations[owner.provider], context == claim.context, prepared == note {
                return .preparedHere(note)
            }
            return .inherited(note)
        }
    }

    /// Enqueue before yielding so a later Sign Out of Everything also erases this write.
    private func renewalFile(_ owner: KeyRenewal.Owner, _ change: KeyRenewal.Change) async -> KeyRenewal.State {
        await withCheckedContinuation { continuation in
            FileWork.shared.submit { [vault] in
                continuation.resume(returning: KeyRenewal.apply(change, to: owner, in: vault))
            }
        }
    }

    func renewal(_ owner: KeyRenewal.Owner, _ change: KeyRenewal.Change = .inspect,
                 engineEpoch: @MainActor () -> [Int] = { [] }) async -> KeyRenewal.State {
        guard let claim = reserveRenewal(owner, expecting: change.expected, engine: engineEpoch()) else { return .unavailable }
        defer { releaseRenewal(claim) }
        if case .advance(let expected, .requested, _) = change {
            guard let (context, prepared) = preparations[owner.provider],
                  context == claim.context, prepared == expected else { return .unavailable }
            // A cancelled or uncertain write must not give the caller a second attempt.
            preparations[owner.provider] = nil
        }
        // The unlink may commit before cancellation is observed. A restored copy of that
        // exact receipt must never regain the permission we are retiring.
        if case .finish(let expected) = change, preparations[owner.provider]?.1 == expected {
            preparations[owner.provider] = nil
        }
        let local = change.expected != nil && change.expected == localReceipts[owner.provider]
        if local, case .finish(let note) = change,
           note.phase != .ready || note.replacement.map(Running.fingerprint) == owner.source {
            localReceipts[owner.provider] = nil
        }
        let result = await renewalFile(owner, change)
        guard current(claim, engineEpoch()) else { return .unavailable }
        if case .pending(let note) = result {
            if case .begin = change {
                preparations[owner.provider] = (claim.context, note)
                localReceipts[owner.provider] = note
            } else if local {
                localReceipts[owner.provider] = note
            }
        }
        return result
    }

    /// Reports only whether the verified replacement reached the account store, even on cancellation.
    func installRenewal(_ owner: KeyRenewal.Owner, _ ready: KeyRenewal) async -> Bool {
        await installRenewal(owner, ready, engineEpoch: { [] }) != .unverified
    }

    /// Keep a durable replacement in memory even if the engine changed during the write. A superseded
    /// caller cannot use this confirmation to continue the operation. Cleanup is a separate step.
    func installRenewal(_ owner: KeyRenewal.Owner, _ ready: KeyRenewal,
                        engineEpoch: @MainActor () -> [Int]) async -> KeyRenewal.Installation {
        guard let claim = reserveRenewal(owner, expecting: ready, engine: engineEpoch()) else { return .unverified }
        defer { releaseRenewal(claim) }
        guard ready.provider == owner.provider, ready.source == owner.source,
              let replacement = ready.replacement, Running.fingerprint(replacement) != owner.source else { return .unverified }
        let version = saveVersions["accounts"], epoch = forgetEpoch, original = accounts
        let updated = original.merging([owner.provider.rawValue: replacement]) { _, new in new }
        let cancelled = Mutex(false)
        let installed = await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                FileWork.shared.submit { [vault, publicationLock] in
                    let ok = ready.install(original: original, updated: updated, in: vault, publicationLock: publicationLock) { rename in
                        owner.incarnation.departing.withLock { departing in
                            !departing && cancelled.withLock { !$0 && rename() }
                        }
                    }
                    continuation.resume(returning: ok)
                }
            }
        } onCancel: { cancelled.withLock { $0 = true } }
        // Once the rename is verified, cancellation alone cannot roll it back.
        guard installed, saveVersions["accounts"] == version, forgetEpoch == epoch,
              accounts == original, renewalOwner(owner.provider) == owner else { return .unverified }
        let active = current(claim, engineEpoch())
        saveVersions["accounts", default: 0] += 1
        let owned = localReceipts[owner.provider] == ready
        invalidateRenewal(owner.provider)
        if owned { localReceipts[owner.provider] = ready }
        pendingTailscaleKeyWrite?.revoke()
        accounts = updated
        return active ? .confirmed : .superseded
    }

    private func invalidateRenewal(_ provider: KeyRenewal.Provider) {
        renewalIDs[provider] = nil
        localReceipts[provider] = nil
        departures[provider] = nil
        reservations[provider] = nil
        preparations[provider] = nil
    }

    /// Fence renewal as soon as the user requests sign-out, including while the VPN stops.
    func beginAccountSignOut(_ provider: String) {
        if accounts[provider] != nil { withdrawPublication() }
        if provider == "mullvad", accounts[provider] != nil {
            receiptDeparting = true
            receiptIncarnation = UUID()
        }
        guard let key = KeyRenewal.Provider(rawValue: provider), accounts[provider] != nil else { return }
        signingOutRenewals.insert(key)
        renewalIDs[key]?.departing.withLock { $0 = true }
    }

    func account(_ provider: String, _ blob: String?, completion: (@MainActor @Sendable (Bool) -> Void)? = nil) {
        reloadHeld()
        withdrawPublication()
        pendingTailscaleKeyWrite?.revoke()
        if let key = KeyRenewal.Provider(rawValue: provider) {
            let explicit = signingOutRenewals.remove(key) != nil
            let note = localReceipts[key], account = accounts[provider]
            invalidateRenewal(key)
            if blob == nil, let account {
                if explicit && key == .ivpn {
                    departures[key] = .init(provider: key, source: Running.fingerprint(account))
                } else if !explicit, let note {
                    departures[key] = .init(provider: key, source: Running.fingerprint(account), receipt: note)
                }
            }
        }
        accounts[provider] = blob
        if setup.pristine { update { $0.pristine = false } }
        if provider == "mullvad" { receiptDeparting = false }
        // A sign-out that couldn't be written would come back after a restart: say so like any unsaved change.
        save("accounts", accounts, completion: completion)
        if blob == nil {
            linksOwed = true
            defaults.set(true, forKey: "linksCleanupPending")
            rememberLinks([:])
        }
    }

    /// Still showing stand-ins for files the keychain wouldn't open: nothing saved now would last.
    var isHeld: Bool { !held.isEmpty }

    /// The setup that shows is a stand-in (held for the keychain, or saved by a newer unbraid): nothing may connect, be
    /// sealed or change the engine with it.
    var setupStandIn: Bool { isHeld || newerSetup }

    struct FallbackScope: Equatable {
        let prefs: Prefs
        fileprivate let version: Int?
        fileprivate let erase: Int

        func followsSave(after previous: Self) -> Bool {
            erase == previous.erase && (version ?? 0) > (previous.version ?? 0)
        }
    }

    /// The emergency fallback sends traffic Direct. Only a readable setup with no explicit Block rules may start it.
    /// Held accounts alone are unrelated.
    var fallbackScope: FallbackScope? {
        guard !newerSetup, !held.contains("setup.bin"),
              !setup.apps.values.contains(BLOCK), !setup.sites.values.contains(BLOCK) else { return nil }
        return .init(prefs: setup.prefs, version: saveVersions["setup"], erase: forgetEpoch)
    }

    /// Leaves a setup saved by a newer unbraid: it is kept as "setup.bin.newer", and the default setup is saved in its
    /// place. The remembered networks are kept beside it as "networks.bin.newer": once its profiles are gone, every
    /// network's profile here is cleared. Provider sign-ins (accounts.bin) stay. False, with nothing replaced, when a
    /// copy couldn't be made: the newer setup is never replaced without one.
    @discardableResult
    func startFresh() -> Bool {
        guard newerSetup else { return true }
        if setupReadBlock == .unsupportedDNSRules {
            guard let request = unsupportedSetupReset else { return false }
            return startFresh(unsupported: request) == .started
        }
        return startFreshKeepingCopy() == .started
    }

    func startFresh(unsupported request: UnsupportedSetupReset) -> StartFreshResult {
        guard unsupportedSetupReset == request else { return .changed }
        return startFreshKeepingCopy(expectedDigest: request.digest)
    }

    private struct SetupChanged: Error {}

    private func startFreshKeepingCopy(expectedDigest: Data? = nil) -> StartFreshResult {
        do {
            try keepCopy("setup.bin", expectedDigest: expectedDigest)
            if FileManager.default.fileExists(atPath: dir.appending(path: "networks.bin").path) { try keepCopy("networks.bin") }
            if FileManager.default.fileExists(atPath: dir.appending(path: "tailscale.bin").path) {
                try keepCopy("tailscale.bin")
                guard vault.write("tailscale.bin", nil) else { return .copyFailed }
            }
        } catch is SetupChanged {
            setupBlock?.unsupportedReset = nil
            return .changed
        } catch {
            Log.error("store: newer setup not kept, nothing replaced", error: error)
            return .copyFailed
        }
        tsAccounts = TsAccounts()
        tsAccountsHeld = false
        oweErase(account: nil)
        setupBlock = nil
        setupUnsaved = false
        var s = Setup()
        s.profileSalt = UUID().uuidString
        withdrawPublication()
        setup = s
        save("setup", s)
        return .started
    }

    /// Copies `name` to "<name>.newer": made beside it first and checked, then moved into place, so an earlier copy gives
    /// way only to a whole new one.
    private func keepCopy(_ name: String, expectedDigest: Data? = nil) throws {
        let file = dir.appending(path: name), copy = dir.appending(path: "\(name).newer")
        let staged = dir.appending(path: "\(name).newer.\(UUID().uuidString)")
        do {
            try FileManager.default.copyItem(at: file, to: staged)
            if let expectedDigest {
                guard let data = try vault.open(staged.lastPathComponent) else { throw CocoaError(.fileReadNoSuchFile) }
                guard Data(SHA256.hash(data: data)) == expectedDigest else { throw SetupChanged() }
            }
            guard FileManager.default.contentsEqual(atPath: file.path, andPath: staged.path) else { throw CocoaError(.fileWriteUnknown) }
            _ = try FileManager.default.replaceItemAt(copy, withItemAt: staged)
        } catch {
            try? FileManager.default.removeItem(at: staged)
            throw error
        }
    }

    /// Opens held files once the keychain answers: their contents come back in place of the stand-ins. Returns the
    /// files reloaded, whose stand-in values must not be written after them.
    @discardableResult
    func reloadHeld() -> Set<String> {
        reloadNetworks()
        if tsAccountsHeld, vault.keyAvailable { loadTsAccounts(keyed: true) }
        guard !held.isEmpty, vault.keyAvailable else { return [] }
        // With the key read, a file that still won't open is kept as ".bad" before the stand-in may be written over it.
        var migrate = false, unkept: Set<String> = []
        var blocked: SetupBlockObservation?
        if held.contains("setup.bin"), var s = Self.load(vault, "setup.bin", Setup.self, dir, keyed: true, unkept: &unkept,
                                                          blocked: &blocked, netbirdSupported: netbirdSupported) {
            let linked = Backup.linked(s)
            migrate = s.profileSalt == nil || linked != s
            s = linked
            if s.profileSalt == nil { s.profileSalt = UUID().uuidString }
            setup = s; setupUnsaved = false; widgetSetupReady = true
        }
        if held.contains("accounts.bin"), let a = Self.load(vault, "accounts.bin", [String: String].self, dir, keyed: true, unkept: &unkept) { accounts = a; accountsUnsaved = false }
        if let blocked { setupBlock = blocked }
        let reloaded = held
        held = unkept
        if migrate { save("setup", setup) }
        if !reloaded.isEmpty { heldReloaded?() }
        return reloaded
    }

    /// Told, right inside `reloadHeld`, that held files came back: before the caller acts on what they hold (a takeover
    /// reading the accounts, say).
    @ObservationIgnored var heldReloaded: (@MainActor () -> Void)?

    /// In-memory identity for delayed enrollment work, even if the same credentials return.
    /// Changes to the saved credential itself. An erase of the old extension copy doesn't install a new key.
    @ObservationIgnored private(set) var tailscaleCredentialIdentity = 0
    @ObservationIgnored private(set) var tailscaleTimerIdentity = 0
    @ObservationIgnored private(set) var tailnetDNSIdentity = 0
    @ObservationIgnored private var issuedTailscaleKey: TsLogin.PendingKeyProof?
    @ObservationIgnored private var pendingTailscaleSubmission: TailscaleSubmission?
    @ObservationIgnored private var tailscaleSubmissionWait: CheckedContinuation<Void, Never>?
    @ObservationIgnored private var tailscaleWipeVersion = 0
    @ObservationIgnored private var pendingTailscaleWipeStep: TailscaleWipeStep?

    enum TailscaleWipeStep { case begin, prepare }

    struct TailscaleSubmission: Equatable, Sendable {
        fileprivate let proof: TsLogin.PendingKeyProof
        fileprivate let version: Int?
        fileprivate let erase: Int
        fileprivate let requiresWipe: Bool
    }

    var currentTailscaleKeyProof: TsLogin.PendingKeyProof? {
        guard !setupStandIn, let proof = issuedTailscaleKey, proof.matches(setup.home) else { return nil }
        return proof
    }

    /// The caller is the immediate source of explicit Connect, before any task or queued prompt.
    func issueTailscaleKeyForConnect() -> TsLogin.PendingKeyProof? {
        guard widgetSetupReady, !setupStandIn, !setupUnsaved else { return nil }
        invalidateTailscaleSubmission()
        issuedTailscaleKey = TsLogin.PendingKeyProof(setup.home)
        return issuedTailscaleKey
    }

    /// Records a real accepted key submission without granting use before its exact write is verified.
    func captureTailscaleSubmission(requiresWipe: Bool) -> TailscaleSubmission? {
        guard !setupStandIn, let proof = TsLogin.PendingKeyProof(setup.home) else { return nil }
        pendingTailscaleKeyWrite?.invalidateResolution()
        tailscaleCredentialIdentity += 1
        tailscaleTimerIdentity += 1
        tailnetDNSIdentity += 1
        issuedTailscaleKey = nil
        invalidateTailscaleSubmission()
        let submission = TailscaleSubmission(proof: proof, version: saveVersions["setup"], erase: forgetEpoch, requiresWipe: requiresWipe)
        pendingTailscaleSubmission = submission
        return submission
    }

    /// The two existing steps of the one erase belonging to this accepted key entry. Every ordinary wipe, or a
    /// repeated/out-of-order step, invalidates the submission instead of carrying it across an unknown erase.
    @discardableResult
    func requestTailscaleSubmissionWipe(_ submission: TailscaleSubmission, step: TailscaleWipeStep) -> Bool {
        guard pendingTailscaleSubmission == submission else { return false }
        let expected = step == .begin ? pendingTailscaleWipeStep == nil : pendingTailscaleWipeStep == .begin
        guard submission.requiresWipe, tailscaleSubmissionWait == nil, expected,
              saveVersions["setup"] == submission.version, forgetEpoch == submission.erase else {
            invalidateTailscaleSubmission()
            return false
        }
        pendingTailscaleWipeStep = step
        oweErase(account: setup.home.tsAccount ?? "", preserveSubmission: true)
        return true
    }

    func finishTailscaleSubmission(_ submission: TailscaleSubmission, while still: () -> Bool = { true }) async -> TsLogin.PendingKeyProof? {
        let wipe = tailscaleWipeVersion
        let expectedStep: TailscaleWipeStep? = submission.requiresWipe ? .prepare : nil
        func current() -> Bool {
            still() && !Task.isCancelled &&
                pendingTailscaleSubmission == submission && saveVersions["setup"] == submission.version &&
                forgetEpoch == submission.erase && wipe == tailscaleWipeVersion && pendingTailscaleWipeStep == expectedStep &&
                submission.proof.matches(setup.home) && !setupStandIn && !extensionWipePending
        }
        guard pendingTailscaleSubmission == submission, tailscaleSubmissionWait == nil else { return nil }
        guard !Task.isCancelled, current() else {
            if pendingTailscaleSubmission == submission { invalidateTailscaleSubmission() }
            return nil
        }
        if !widgetSetupReady, !setupUnsaved, submission.version != nil {
            await withTaskCancellationHandler {
                await withCheckedContinuation { tailscaleSubmissionWait = $0 }
            } onCancel: { [weak self] in
                Task { @MainActor in
                    guard let self, self.pendingTailscaleSubmission == submission else { return }
                    self.invalidateTailscaleSubmission()
                }
            }
        }
        guard !Task.isCancelled, current(), widgetSetupReady, !setupUnsaved else {
            if pendingTailscaleSubmission == submission { invalidateTailscaleSubmission() }
            return nil
        }
        invalidateTailscaleSubmission()
        issuedTailscaleKey = submission.proof
        return submission.proof
    }

    private func finishTailscaleSaveWait() {
        let wait = tailscaleSubmissionWait
        tailscaleSubmissionWait = nil
        wait?.resume()
    }

    private func invalidateTailscaleSubmission() {
        pendingTailscaleSubmission = nil
        pendingTailscaleWipeStep = nil
        finishTailscaleSaveWait()
    }

    private func noteExtensionWipe(preserveSubmission: Bool) {
        tailscaleTimerIdentity += 1
        issuedTailscaleKey = nil
        tailscaleWipeVersion += 1
        if !preserveSubmission { invalidateTailscaleSubmission() }
        pendingTailscaleKeyWrite?.revoke()
        defaults.set(true, forKey: "extensionWipePending")
        eraseRevision += 1
    }

    @ObservationIgnored private var tailscaleKeyIntentID: UUID?
    @ObservationIgnored private var tailscaleKeyPreflight: UUID?
    @ObservationIgnored private var pendingTailscaleKeyWrite: PendingTailscaleKeyWrite?

    /// The caller must attest that this exact key is only a pending next-connect copy. Neither the saved key nor the
    /// absence of an enrolled node proves that. The intent itself does not change anything.
    func pendingTailscaleKeyIntent(_ proof: PendingTailscaleKeyProof) -> PendingTailscaleKeyIntent? {
        guard pendingTailscaleKeyWrite == nil, tailscaleKeyPreflight == nil, !setupStandIn, !unsaved, widgetSetupReady, !extensionWipePending,
              !forgetting.contains("setup.bin"), !forgetting.contains("accounts.bin"), setup.pendingSwitch == nil,
              setup.testing.isEmpty, let salt = setup.profileSalt, !salt.isEmpty,
              let key = setup.home.tsAuthKey, !key.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              setup.home.tsEnrolled == nil, setup.home.tsMethod == nil,
              setup.home.tsControlUrl.map({ TsLogin.controlUrl($0) != nil }) ?? true,
              setup.home.tsControlUrl.flatMap(TsLogin.controlUrl) == proof.controller,
              Running.fingerprint(key) == proof.keyFingerprint else { return nil }
        let id = UUID()
        tailscaleKeyIntentID = id
        return PendingTailscaleKeyIntent(id: id, proof: proof, source: setup, accounts: Running.fingerprints(accounts),
                                        setupVersion: saveVersions["setup"], accountVersion: saveVersions["accounts"],
                                        eraseEpoch: forgetEpoch, seed: defaults.string(forKey: "setupStamp"))
    }

    private func ownsTailscaleIntent(_ intent: PendingTailscaleKeyIntent) -> Bool {
        widgetSetupReady && !setupStandIn && !unsaved && !extensionWipePending &&
            !forgetting.contains("setup.bin") && !forgetting.contains("accounts.bin") &&
            saveVersions["setup"] == intent.setupVersion && saveVersions["accounts"] == intent.accountVersion &&
            forgetEpoch == intent.eraseEpoch && defaults.string(forKey: "setupStamp") == intent.seed &&
            setup == intent.source && setup.profileSalt == intent.source.profileSalt &&
            Running.fingerprints(accounts) == intent.accounts
    }

    /// The witness is a synchronous, nonblocking snapshot of current authority. It is called on MainActor and
    /// FileWork and must never hop to an actor, enter storage, or wait. Revoked generations must never be reused.
    /// This local result never authorizes a connection, browser or follow-up operation. Extension withdrawal and
    /// explicit recovery of a revoked local write are required before wiring a caller.
    func clearPendingTailscaleKey(_ intent: PendingTailscaleKeyIntent,
                                  witness: @escaping @Sendable () -> PendingTailscaleKeyProof?) async -> PendingTailscaleKeyResult {
        guard tailscaleKeyIntentID == intent.id, tailscaleKeyPreflight == nil else { return .unchanged }
        tailscaleKeyIntentID = nil
        guard !Task.isCancelled, ownsTailscaleIntent(intent), witness() == intent.proof else { return .unchanged }
        tailscaleKeyPreflight = intent.id
        defer { if tailscaleKeyPreflight == intent.id { tailscaleKeyPreflight = nil } }

        let source = await FileWork.shared.read { [vault] in
            PendingTailscaleKeyWrite.preflight(intent, in: vault)
        }
        guard let source, tailscaleKeyPreflight == intent.id, pendingTailscaleKeyWrite == nil,
              !Task.isCancelled, ownsTailscaleIntent(intent), witness() == intent.proof else { return .unchanged }

        var cleared = setup
        cleared.home.tsAuthKey = nil
        guard let desired = PendingTailscaleKeyWrite.encode(cleared) else { return .unchanged }
        withdrawPublication()
        let version = (saveVersions["setup"] ?? 0) + 1
        let pending = PendingTailscaleKeyWrite(predecessor: source, intent: intent, witness: witness, binding: cleared.home)
        // Install the fence before publishing: the stamp callback can reenter Store while setup changes.
        pendingTailscaleKeyWrite = pending
        saveVersions["setup"] = version
        widgetSetupReady = false
        setupUnsaved = true
        guard pendingTailscaleKeyWrite === pending, saveVersions["setup"] == version, pending.revision == 0 else {
            if pendingTailscaleKeyWrite === pending { pendingTailscaleKeyWrite = nil }
            return .superseded
        }
        setup = cleared
        return await attemptTailscaleKeyClear(pending, first: (desired, version))
    }

    /// One explicit fresh comparison. A newer unrelated edit remains in memory until this guarded save verifies it.
    @discardableResult
    func retryPendingTailscaleKeyClear() async -> PendingTailscaleKeyResult {
        guard let pending = pendingTailscaleKeyWrite else { return .unchanged }
        return await attemptTailscaleKeyClear(pending)
    }

    /// Reads the fenced operation in the file queue. A matching predecessor can be considered for a fresh
    /// decision, but it does not restore the retired operation's authority or make any changes to disk.
    func inspectPendingTailscaleKeyResolution() async -> PendingTailscaleKeyInspection {
        guard let pending = pendingTailscaleKeyWrite, !pending.writing, !pending.inspecting, !pending.hasAuthority,
              let edit = resolutionEdit(pending), !Task.isCancelled else { return .unavailable }
        pending.inspecting = true
        pending.resolution = nil
        defer { pending.inspecting = false }
        let target = pending.attemptedTarget
        let version = saveVersions["setup"]
        let side = await FileWork.shared.read { [vault] in pending.inspect(target: target, in: vault) }
        guard resolutionEdit(pending) == edit, saveVersions["setup"] == version, !Task.isCancelled else { return .unavailable }
        switch side {
        case .predecessor:
            let resolution = pending.challenge(edit: edit, version: version)
            pending.resolution = resolution
            return .predecessor(resolution)
        case .clearedTarget: return .clearedTarget
        case .unavailable: return .unavailable
        }
    }

    /// Dormant. The independent witness must attest retirement of this exact pending-only predecessor and
    /// operation. It is a nonblocking, nonreentrant snapshot, never a request to perform retirement or use the key.
    func confirmPendingTailscaleKeyResolution(
        _ resolution: PendingTailscaleKeyResolution,
        witness: @escaping @Sendable () -> PendingTailscaleKeyRetirement?
    ) async -> PendingTailscaleKeyResolutionResult {
        guard let pending = pendingTailscaleKeyWrite, pending.resolution == resolution else { return .refused }
        pending.resolution = nil
        guard resolutionEdit(pending) == resolution.edit, saveVersions["setup"] == resolution.version, !Task.isCancelled,
              let desired = PendingTailscaleKeyWrite.encode(setup), resolution.matches(witness()) else { return .refused }
        let revision = pending.revision, epoch = forgetEpoch
        let cancelled = Mutex(false)
        pending.writing = true
        let result = await withTaskCancellationHandler {
            await FileWork.shared.read { [vault, publicationLock] in
                pending.writeConfirmed(desired, resolution: resolution, witness: witness, in: vault, publicationLock: publicationLock,
                                       cancelled: { cancelled.withLock { $0 } })
            }
        } onCancel: { cancelled.withLock { $0 = true } }
        _ = settlePendingTailscaleKeyWrite(result, pending: pending, desired: desired, version: resolution.version,
                                            epoch: epoch, revision: revision, resolutionEdit: resolution.edit)
        // A later cancellation or loss of the witness cannot undo a verified rename. This fact has no
        // authority to start anything and does not say that the saved edit is still the latest.
        if result.verified { return .persisted }
        return result.renamed ? .uncertain : .refused
    }

    private func resolutionEdit(_ pending: PendingTailscaleKeyWrite) -> Int? {
        guard pendingTailscaleKeyWrite === pending, forgetEpoch == pending.eraseEpoch, !pending.writing,
              !forgetting.contains("setup.bin"), !forgetting.contains("accounts.bin"),
              setupUnsaved, !setupStandIn, !accountsUnsaved, !extensionWipePending,
              setup.home.tsAuthKey == nil, setup.home.tsEnrolled == nil, setup.home.tsMethod == nil,
              setup.testing.isEmpty, setup.pendingSwitch == nil else { return nil }
        return pending.resolutionEdit
    }

    private func attemptTailscaleKeyClear(_ pending: PendingTailscaleKeyWrite,
                                          first: (bytes: Data, version: Int)? = nil) async -> PendingTailscaleKeyResult {
        guard pendingTailscaleKeyWrite === pending, first == nil || pending.revision == 0 else { return .superseded }
        guard !pending.writing, !pending.inspecting, !setupStandIn, !extensionWipePending, !Task.isCancelled,
              setup.testing.isEmpty, setup.pendingSwitch == nil,
              let desired = first?.bytes ?? PendingTailscaleKeyWrite.encode(setup) else { return .unconfirmed }
        pending.resolution = nil
        let version = first?.version ?? saveVersions["setup"], epoch = forgetEpoch
        let priorTarget = pending.attemptedTarget, revision = pending.revision
        let expectedAccounts = Running.fingerprints(accounts)
        // A newly supplied key is an explicit new value, even if its bytes repeat the prior value.
        let explicitKey = first == nil && setup.home.tsAuthKey != nil
        let cancelled = Mutex(false)
        pending.writing = true
        let result = await withTaskCancellationHandler {
            await FileWork.shared.read { [vault, publicationLock] in
                pending.write(desired, previousTarget: priorTarget, explicitKey: explicitKey, revision: revision,
                              accounts: expectedAccounts, in: vault, publicationLock: publicationLock, cancelled: cancelled)
            }
        } onCancel: { cancelled.withLock { $0 = true } }
        guard settlePendingTailscaleKeyWrite(result, pending: pending, desired: desired, version: version,
                                               epoch: epoch, revision: revision) else { return .superseded }
        if Task.isCancelled || !pending.hasAuthority || saveVersions["setup"] != version || forgetEpoch != epoch {
            return .superseded
        }
        return result.verified ? .verified : .unconfirmed
    }

    private func settlePendingTailscaleKeyWrite(_ result: PendingTailscaleKeyWrite.Attempt, pending: PendingTailscaleKeyWrite,
                                                desired: Data, version: Int?, epoch: Int, revision: Int,
                                                resolutionEdit: Int? = nil) -> Bool {
        func ownsWrite() -> Bool { pendingTailscaleKeyWrite === pending && forgetEpoch == epoch }
        func currentWrite() -> Bool {
            ownsWrite() && saveVersions["setup"] == version && pending.revision == revision
                && (resolutionEdit == nil || pending.resolutionEdit == resolutionEdit)
        }
        guard ownsWrite() else { return false }
        pending.writing = false
        if result.renamed { pending.attemptedTarget = desired }
        if result.verified, currentWrite() {
            // Either observation can synchronously queue an edit or revoke the claim before its setter returns.
            setupUnsaved = false
            if currentWrite() { widgetSetupReady = true }
            guard currentWrite() else {
                if ownsWrite() { widgetSetupReady = false }
                if ownsWrite() { setupUnsaved = true }
                return false
            }
            pendingTailscaleKeyWrite = nil
            if let version { runSaveCleanups("setup", through: version) }
        }
        return true
    }

    /// Retry the current values, even when the user hasn't changed them again. Dismissal never marks them saved.
    func retrySave() {
        reloadHeld()
        if setupUnsaved {
            if let pending = pendingTailscaleKeyWrite {
                let version = saveVersions["setup"]
                Task {
                    guard pendingTailscaleKeyWrite === pending, saveVersions["setup"] == version else { return }
                    await attemptTailscaleKeyClear(pending)
                }
            } else {
                save("setup", setup)
            }
        }
        if accountsUnsaved { save("accounts", accounts) }
        if linksOwed { rememberLinks([:]) }
        unsavedDismissed = false
    }

    @ObservationIgnored private var saveCleanups: [String: [(Int, @MainActor @Sendable () -> Void)]] = [:]

    private nonisolated static let receiptFile = "commit-receipt.bin"
    private nonisolated struct ReceiptVersion: Equatable, Sendable {
        let edit: Int
        let setup: Int?
        let accounts: Int?
        let erase: Int
        let incarnation: UUID
    }

    private nonisolated struct ReceiptRecord: Codable, Equatable, Sendable {
        let identity: CommitReceipt.Identity
        let setupDigest: Data
        let accountsDigest: Data
    }

    private struct ReceiptState {
        let version: ReceiptVersion
        let record: ReceiptRecord
        let receipt: CommitReceipt
        var spent = false
    }

    @ObservationIgnored private var receiptEdit = 0
    // A relaunch cannot attest to continuity of the previous process's account episode.
    @ObservationIgnored private var receiptIncarnation = UUID()
    @ObservationIgnored private var receiptDeparting = false
    @ObservationIgnored private var receiptPendingSaves: [String: Int] = [:]
    @ObservationIgnored private var receiptVerifying = false
    @ObservationIgnored private var receiptState: ReceiptState?

    private var receiptVersion: ReceiptVersion? {
        guard !receiptDeparting, accounts["mullvad"]?.isEmpty == false,
              let salt = setup.profileSalt, UUID(uuidString: salt) != nil,
              !unsaved, widgetSetupReady, pendingTailscaleKeyWrite == nil, !newerSetup, held.isEmpty,
              receiptPendingSaves.isEmpty, forgetting.isDisjoint(with: ["setup.bin", "accounts.bin", Self.receiptFile])
        else { return nil }
        return .init(edit: receiptEdit, setup: saveVersions["setup"], accounts: saveVersions["accounts"],
                     erase: forgetEpoch, incarnation: receiptIncarnation)
    }

    /// Ask for proof of the current committed intent. Merely queuing a save cannot issue it.
    func committedSetup() async -> CommitReceipt? {
        await verifyCommitReceipt(consuming: nil)
    }

    /// Return the identity for the publication check only once, while both authenticated files are still current.
    func consumeCommitReceipt(_ receipt: CommitReceipt) async -> CommitReceipt.Identity? {
        await verifyCommitReceipt(consuming: receipt)?.identity
    }

    private func verifyCommitReceipt(consuming receipt: CommitReceipt?) async -> CommitReceipt? {
        guard !Task.isCancelled, !receiptVerifying, let version = receiptVersion else { return nil }
        let previous = receiptState
        if let receipt {
            guard previous?.receipt === receipt, previous?.spent == false, previous?.version == version else { return nil }
        }
        receiptVerifying = true
        defer { receiptVerifying = false }
        let priorRecord = previous?.record
        let reuse = previous?.version == version
        let checkAccounts = previous?.version.accounts == version.accounts
        let record = await FileWork.shared.read { [vault, setup, accounts] in
            Self.verifyReceipt(in: vault, setup: setup, accounts: accounts, incarnation: version.incarnation,
                               prior: priorRecord, reuse: reuse, checkAccounts: checkAccounts)
        }
        guard !Task.isCancelled, receiptVersion == version else { return nil }
        guard let record else {
            receiptState = nil
            receiptIncarnation = UUID()
            return nil
        }
        if !reuse {
            receiptState = .init(version: version, record: record, receipt: CommitReceipt(record.identity))
        }
        if receipt != nil { receiptState?.spent = true }
        return receiptState?.receipt
    }

    private nonisolated static func verifyReceipt(in vault: Sealed, setup: Setup, accounts: [String: String],
                                                   incarnation: UUID, prior: ReceiptRecord?, reuse: Bool,
                                                   checkAccounts: Bool) -> ReceiptRecord? {
        do {
            guard let savedSetup = try vault.openSnapshot("setup.bin"),
                  let savedAccounts = try vault.openSnapshot("accounts.bin") else { return nil }
            let decoded = try Setup.trustedDecoder().decode(Setup.self, from: savedSetup.plaintext)
            let blobs = try JSONDecoder().decode([String: String].self, from: savedAccounts.plaintext)
            guard decoded == setup, decoded.profileSalt == setup.profileSalt, blobs.count == accounts.count,
                  accounts.allSatisfy({ blobs[$0.key]?.utf8.elementsEqual($0.value.utf8) == true }) else { return nil }
            let setupDigest = Data(SHA256.hash(data: savedSetup.ciphertext))
            let accountsDigest = Data(SHA256.hash(data: savedAccounts.ciphertext))
            let savedRecord = try vault.openSnapshot(receiptFile)
            let stored = try savedRecord.map { try JSONDecoder().decode(ReceiptRecord.self, from: $0.plaintext) }
            if let prior {
                guard prior == stored, !checkAccounts || prior.accountsDigest == accountsDigest else { return nil }
            }
            let record: ReceiptRecord
            let recordSnapshot: Sealed.Snapshot
            if reuse, let prior, let savedRecord {
                guard prior.setupDigest == setupDigest, prior.accountsDigest == accountsDigest else { return nil }
                record = prior
                recordSnapshot = savedRecord
            } else {
                let revision = stored?.identity.revision ?? 0
                guard revision < UInt64.max else { return nil }
                record = .init(identity: .init(storeID: stored?.identity.storeID ?? UUID(),
                                               revision: revision + 1, accountIncarnation: incarnation),
                               setupDigest: setupDigest, accountsDigest: accountsDigest)
                let bytes = try JSONEncoder().encode(record)
                guard vault.write(receiptFile, bytes), let written = try vault.openSnapshot(receiptFile),
                      written.plaintext == bytes else { return nil }
                recordSnapshot = written
            }
            guard vault.syncDirectory(), vault.contains(savedSetup, named: "setup.bin"),
                  vault.contains(savedAccounts, named: "accounts.bin"),
                  vault.contains(recordSnapshot, named: receiptFile) else { return nil }
            return record
        } catch { return nil }
    }

    /// Run after the next successful write of this file, including a later retry.
    func afterSave(_ name: String, _ cleanup: @escaping @MainActor @Sendable () -> Void) {
        saveCleanups[name, default: []].append(((saveVersions[name] ?? 0) + 1, cleanup))
    }

    /// A stale completion cannot clear a newer failure or report failure for a value already replaced.
    /// Confirm the current setup after a group of changes. A superseded or held write is never acknowledged.
    func confirmSetup(_ completion: @escaping @MainActor @Sendable (Bool) -> Void) {
        if reloadHeld().contains("setup.bin") { completion(false); return }
        if !isHeld, setup.profileSalt == nil { setup.profileSalt = UUID().uuidString }
        save("setup", setup, completion: completion)
    }

    private func save<T: Encodable & Sendable>(_ name: String, _ value: T, completion: (@MainActor @Sendable (Bool) -> Void)? = nil) {
        // `value` was taken from the stand-in: once the real file came back, it is never written over it.
        if reloadHeld().contains("\(name).bin"), !held.contains("\(name).bin") { completion?(false); return }
        unsavedDismissed = false
        if name == "setup" {
            invalidateTailscaleSubmission()
            widgetSetupReady = false
            if let pending = pendingTailscaleKeyWrite {
                // A failed exact comparison must not fall through to an unconditional setup save.
                pending.noteSetupEdit()
                saveVersions[name, default: 0] += 1
                setupUnsaved = true
                completion?(false)
                return
            }
        }
        // Still held, or saved by a newer unbraid: the real file stays as it is, and the change is reported unsaved.
        if held.contains("\(name).bin") || name == "setup" && newerSetup {
            if name == "setup" { setupUnsaved = true } else { accountsUnsaved = true }
            completion?(false)
            return
        }
        saveVersions[name, default: 0] += 1
        let version = saveVersions[name] ?? 0, epoch = forgetEpoch
        receiptPendingSaves[name] = version
        if let completion { awaiting[name, default: []].append((version, epoch, completion)) }
        let removing = name == "accounts" ? Array(departures.values) : []
        FileWork.shared.submit { [vault, publicationLock, weak self] in
            let verified = removing.compactMap { $0.matchingReceipt(in: vault) }
            let encoder = name == "setup" ? Setup.trustedEncoder(includeProfileSalt: true) : JSONEncoder()
            // A value that won't encode is a failed save: nil would delete the file.
            let ok = (try? encoder.encode(value)).map { bytes in
                vault.replace("\(name).bin", with: bytes, committing: { rename in
                    Self.beforeCredentialWrite(publicationLock, or: false, rename)
                })
            } ?? false
            if !ok { Log.error("store: not saved", facts: name) }
            if ok {
                for receipt in verified where !receipt.retireAfterDeparture(in: vault) {
                    Log.error("store: unfinished key change cleanup unconfirmed")
                }
            }
            Task { @MainActor in
                guard let self else { completion?(false); return }
                if ok { self.written("\(name).bin", epoch) }
                let current = self.saveVersions[name] == version && self.forgetEpoch == epoch
                if current {
                    if name == "setup" {
                        self.setupUnsaved = !ok
                        self.widgetSetupReady = ok
                        if self.pendingTailscaleSubmission?.version == version {
                            if ok { self.finishTailscaleSaveWait() } else { self.invalidateTailscaleSubmission() }
                        }
                    } else { self.accountsUnsaved = !ok }
                }
                if current && ok && name == "accounts" { self.departures.removeAll() }
                if ok && epoch == self.forgetEpoch {
                    self.runSaveCleanups(name, through: version)
                }
                self.settle(name, version: version, epoch: epoch, ok: ok, current: current)
                if self.receiptPendingSaves[name] == version { self.receiptPendingSaves[name] = nil }
            }
        }
    }

    private func runSaveCleanups(_ name: String, through version: Int) {
        let ready = (saveCleanups[name] ?? []).filter { $0.0 <= version }
        saveCleanups[name]?.removeAll { $0.0 <= version }
        ready.forEach { $0.1() }
    }

    /// Changes waiting to hear whether a write holding them reached the disk: (save version, forget epoch, completion).
    @ObservationIgnored private var awaiting: [String: [(Int, Int, @MainActor @Sendable (Bool) -> Void)]] = [:]

    /// Every write holds the whole value, so a later one that succeeds also saves the changes of earlier ones still
    /// waiting (they are told yes); a failed write answers only once nothing newer is on its way. A Sign Out of
    /// Everything in between answers no.
    private func settle(_ name: String, version: Int, epoch: Int, ok: Bool, current: Bool) {
        guard ok || current else { return }
        var left: [(Int, Int, @MainActor @Sendable (Bool) -> Void)] = []
        for w in awaiting[name] ?? [] {
            if w.0 > version { left.append(w) } else { w.2(ok && w.1 == epoch && epoch == forgetEpoch) }
        }
        awaiting[name] = left.isEmpty ? nil : left
    }

    /// For credential files written outside the store (the running tunnel's record): call the result with whether the
    /// write succeeded.
    func writing(_ name: String) -> @Sendable (Bool) -> Void {
        let epoch = forgetEpoch
        return { [weak self] ok in if ok { Task { @MainActor in self?.written(name, epoch) } } }
    }

    /// A Sign Out of Everything couldn't delete it yet: never read back.
    func awaitsDeletion(_ name: String) -> Bool { forgetting.contains(name) }

    /// A file written after the last Sign Out of Everything holds new data: a deletion still pending must not take it.
    private func written(_ name: String, _ epoch: Int) {
        guard epoch == forgetEpoch, forgetting.remove(name) != nil else { return }
        persistForgetting()
    }

    private(set) var tsAccounts = TsAccounts()
    private(set) var tsAccountsHeld = false

    private func loadTsAccounts(keyed: Bool) {
        let file = "tailscale.bin"
        guard !forgetting.contains(file), FileManager.default.fileExists(atPath: dir.appending(path: file).path) else {
            tsAccountsHeld = false
            return
        }
        var unkept: Set<String> = []
        let saved = SavedDecoding.$format11DNS.withValue(true) {
            Self.load(vault, file, TsAccounts.self, dir, keyed: keyed, unkept: &unkept)
        }
        tsAccountsHeld = saved == nil && (!keyed || !unkept.isEmpty)
        if var saved {
            saved.entries = saved.entries.map { $0.withoutNetbird() }
            tsAccounts = saved
        }
    }

    /// The outgoing account must be safe on disk before a setup can point at another one.
    @discardableResult
    func saveTsAccounts(_ list: TsAccounts) -> Bool {
        var list = list
        list.entries = list.entries.map { $0.withoutNetbird() }
        guard !tsAccountsHeld, !setupStandIn, !forgetAllRequested, list.entries.count <= 8,
              list.entries.allSatisfy({ $0.id.isEmpty || ConfigVet.validAccount($0.id) }),
              let data = try? Setup.trustedEncoder().encode(list), vault.write("tailscale.bin", data) else { return false }
        written("tailscale.bin", forgetEpoch)
        tsAccounts = list
        return true
    }

    // MARK: The last network report from this Mac's NetBird account

    private nonisolated static let netbirdMapFile = "netbird-map.bin"
    @ObservationIgnored private var netbirdMapLoaded = false
    @ObservationIgnored private var netbirdMapVersion = 0
    @ObservationIgnored private var netbirdMap: NbStatus.SavedMap?

    func netbirdRules(for account: String) -> NbStatus.Rules? { netbirdReport(for: account)?.rules }

    func netbirdExitNodes(for account: String) -> [NbStatus.ExitNode] { netbirdReport(for: account)?.exitNodes ?? [] }

    private func netbirdReport(for account: String) -> NbStatus.SavedMap? {
        guard !setupStandIn, !forgetAllRequested, setup.home.nbAccount == account else { return nil }
        if !netbirdMapLoaded {
            netbirdMapLoaded = true
            if !awaitsDeletion(Self.netbirdMapFile), let data = vault.read(Self.netbirdMapFile) {
                netbirdMap = NbStatus.SavedMap.open(data, account: account)
            }
        }
        return netbirdMap?.account == account ? netbirdMap : nil
    }

    func saveNetbirdRules(_ rules: NbStatus.Rules, exitNodes: [NbStatus.ExitNode], account: String) {
        guard !setupStandIn, !forgetAllRequested, setup.home.nbAccount == account else { return }
        let map = NbStatus.SavedMap(account: account, rules: rules, exitNodes: exitNodes)
        guard netbirdReport(for: account) != map else { return }
        let epoch = forgetEpoch, version = netbirdMapVersion
        netbirdMap = map
        FileWork.shared.submit { [vault, weak self] in
            let file = Self.netbirdMapFile
            let ok = (try? JSONEncoder().encode(map)).map { vault.write(file, $0) } ?? false
            Task { @MainActor in
                guard let self, version == self.netbirdMapVersion else { return }
                if ok { self.written(file, epoch) }
                else if self.netbirdMap == map { self.netbirdMap = nil }
            }
        }
    }

    private func clearNetbirdMap() {
        netbirdMapLoaded = true
        netbirdMap = nil
        netbirdMapVersion += 1
        let file = Self.netbirdMapFile, epoch = forgetEpoch, version = netbirdMapVersion
        forgetting.insert(file)
        persistForgetting()
        FileWork.shared.submit { [vault, weak self] in
            guard vault.write(file, nil) else { Log.error("store: not deleted", facts: "netbird map"); return }
            Task { @MainActor in
                if let self, version == self.netbirdMapVersion { self.written(file, epoch) }
            }
        }
    }

    // MARK: Networks that switch profile by themselves (sealed: they say where this Mac goes)

    /// The networks the user remembered and the profile for each. Kept apart from the setup, in its own sealed file: a
    /// missing or unreadable one is no rules, with a new salt.
    private(set) var networks = NetworkRules()
    /// The file is there but the keychain wouldn't open it: what shows is a stand-in, never written over the real one,
    /// read again once the key answers.
    @ObservationIgnored private var networksHeld = false

    func updateNetworks(_ f: (inout NetworkRules) -> Void) {
        reloadNetworks()
        var n = networks
        f(&n)
        guard n != networks else { return }
        networks = n
        guard !networksHeld else { Log.error("store: not saved, held", facts: "networks"); return }
        let epoch = forgetEpoch, value = n
        // Not through `save`: its unsaved flags belong to the setup and accounts. A failed write is tried with the next change.
        FileWork.shared.submit { [vault, weak self] in
            let ok = (try? JSONEncoder().encode(value)).map { vault.write("networks.bin", $0) } ?? false
            if !ok { Log.error("store: not saved", facts: "networks") }
            Task { @MainActor in if ok { self?.written("networks.bin", epoch) } }
        }
    }

    /// The real rules, once the keychain answers for a file held at launch.
    func reloadNetworks() {
        guard networksHeld, vault.keyAvailable else { return }
        loadNetworks(keyed: true, readable: !forgetting.contains("networks.bin"))
    }

    private func loadNetworks(keyed: Bool, readable: Bool) {
        let exists = readable && FileManager.default.fileExists(atPath: dir.appending(path: "networks.bin").path)
        var unkept: Set<String> = []
        let loaded = readable ? Self.load(vault, "networks.bin", NetworkRules.self, dir, keyed: keyed, unkept: &unkept) : nil
        networksHeld = loaded == nil && exists && (!keyed || !unkept.isEmpty)
        if let loaded { networks = loaded }
    }

    // MARK: Server catalogues (public data, sealed so that nothing else can plant one)

    nonisolated private struct CountryCache: Codable {
        var provider: String
        var countries: [Country]
        var published: Int64?
    }

    /// A same-user process can write any plain file here, and a location is saved by its country id: a list it planted
    /// could pair a name with another country. Sealed like the rest, an unsealed (older, plain) file is never read.
    nonisolated private static func countryFile(_ provider: String) -> String { "countries-\(provider).bin" }

    private func countryCache(_ provider: String) -> CountryCache? {
        guard let data = vault.read(Self.countryFile(provider)) else { return nil }
        // One provider's sealed list copied over another's is not that provider's.
        guard let cache = try? JSONDecoder().decode(CountryCache.self, from: data), cache.provider == provider else { return nil }
        return cache
    }

    func countries(_ provider: String) -> [Country] { countryCache(provider)?.countries ?? [] }
    func catalogDate(_ provider: String) -> Int64? { countryCache(provider)?.published }

    /// True when the provider's cached catalogue is under a day old (and can be read: with the keychain locked it can't).
    func countriesFresh(_ provider: String) -> Bool {
        guard vault.keyAvailable else { return false }
        let date = try? dir.appending(path: Self.countryFile(provider)).resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate
        // A date ahead of the clock (it was wrong when the file was written) says nothing about its age: not fresh.
        return date.map { let age = -$0.timeIntervalSinceNow; return age >= 0 && age < 86_400 } ?? false
    }

    func countries(_ provider: String, _ list: [Country], published: Int64? = nil) {
        let cache = CountryCache(provider: provider, countries: list, published: published)
        FileWork.shared.submit { [dir, vault] in
            guard let data = try? JSONEncoder().encode(cache), vault.write(Self.countryFile(provider), data) else { return }
            try? FileManager.default.removeItem(at: dir.appending(path: "countries-\(provider).json")) // the plain file of older builds
        }
    }

    /// A list that no longer fits the provider's options: not offered again, even if the next fetch fails.
    func forgetCountries(_ provider: String) {
        let file = dir.appending(path: Self.countryFile(provider))
        FileWork.shared.submit { try? FileManager.default.removeItem(at: file) }
    }

    // MARK: Last good tunnels (hold keys, so sealed)

    /// Last tunnel that worked per "provider|location", used when a provider's API is unreachable.
    func lastLinks() async -> [String: Link] {
        // A file still awaiting deletion holds a signed-out setup's tunnels: never read back.
        if forgetting.contains("links.bin") || linksOwed { return [:] }
        return await FileWork.shared.read { [vault] in Self.links(Self.rawLinks(vault)) }
    }

    /// Merges `add`, keeping only providers still signed in (a sign-out may have raced a connect). `from` are the
    /// accounts the tunnels were made with: one whose provider has since been signed out, or into another account, is
    /// dropped, not cached for that other account to fall back on.
    func rememberLinks(_ add: [String: Link], from used: [String: String]? = nil) {
        let live = Set(accounts.keys), owners = Self.owners(accounts), add = used.map { Self.current(add, made: $0, now: accounts) } ?? add
        // A file still awaiting deletion is never merged back in.
        let stale = forgetting.contains("links.bin"), epoch = forgetEpoch
        linksVersion += 1
        let version = linksVersion, owed = linksOwed
        FileWork.shared.submit { [vault, weak self] in
            var ok = false
            do {
                var all = stale ? [:] : Self.rawLinks(vault)
                for (key, link) in add { all[key] = try JSONSerialization.jsonObject(with: JSONEncoder().encode(link)) }
                let owned = all.filter { live.contains(Self.provider($0.key)) && Self.owned($0.key, by: owners) }
                // Older versions decode the whole dictionary at once. An unreadable record would lose every link.
                let readable = Self.links(owned)
                let merged = owned.filter { readable[$0.key] != nil }
                ok = vault.write("links.bin", try JSONSerialization.data(withJSONObject: merged, options: [.sortedKeys]))
            } catch { Log.error("store: links not encoded") }
            if !ok && owed { _ = Self.delete(vault.dir, ["links.bin"]) }
            Task { @MainActor in
                guard let self else { return }
                if ok { self.written("links.bin", epoch) }
                if ok && self.linksVersion == version && self.forgetEpoch == epoch && self.linksOwed {
                    self.linksOwed = false
                    self.defaults.removeObject(forKey: "linksCleanupPending")
                }
            }
        }
    }

    /// `links.bin`'s records as they are on disk, whatever they hold.
    private nonisolated static func rawLinks(_ vault: Sealed) -> [String: Any] {
        guard let data = vault.read("links.bin"), let all = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return [:] }
        return all
    }

    /// The records that read, each judged on its own: one value this build can't decode (a kind a later build wrote, a
    /// truncated one) leaves the rest usable, where the whole file read as nothing before.
    nonisolated static func links(_ raw: [String: Any]) -> [String: Link] {
        raw.compactMapValues { value in
            // Fragments allowed: a record that isn't an object at all is one to drop, not a crash.
            guard let data = try? JSONSerialization.data(withJSONObject: value, options: .fragmentsAllowed) else { return nil }
            return (try? SavedDecoding.$strict.withValue(true) { try JSONDecoder().decode(Link.self, from: data) })
                ?? (try? JSONDecoder().decode(Link.self, from: data))
        }
    }

    /// The fingerprints `LinkPicker.cacheKey` puts in a cache key, for the accounts signed in now.
    private nonisolated static func owners(_ accounts: [String: String]) -> Set<String> {
        Set(accounts.values.map { String(Running.fingerprint($0).prefix(16)) })
    }

    /// A record whose key names an account that is not signed in can never be read again; one written before keys named
    /// their account names none, and is left alone.
    private nonisolated static func owned(_ cacheKey: String, by owners: Set<String>) -> Bool {
        let parts = cacheKey.split(separator: "|", omittingEmptySubsequences: false)
        guard parts.count > 1, parts[1].hasPrefix("@") else { return true }
        let owner = parts[1].dropFirst()
        return owner.isEmpty || owners.contains(String(owner))
    }

    private nonisolated static func provider(_ cacheKey: String) -> String { String(cacheKey.split(separator: "|").first ?? "") }

    /// The tunnels of `add` whose provider is still signed in to the very account they were made with.
    nonisolated static func current(_ add: [String: Link], made: [String: String], now: [String: String]) -> [String: Link] {
        add.filter { let p = provider($0.key); return made[p] != nil && made[p] == now[p] }
    }

    // MARK: Flags

    /// The app owns pause timing. Keep the active flag and optional wall-clock deadline together across restarts.
    var pause: (until: Date?, since: Date, uptime: TimeInterval?, boot: String?)? {
        get {
            guard var saved = defaults.dictionary(forKey: "pause"), saved["active"] as? Bool == true else { return nil }
            let until = saved["until"] as? Date, since = saved["since"] as? Date ?? .now
            let uptime = saved["uptime"] as? TimeInterval, boot = saved["boot"] as? String
            guard let until, let currentBoot = PauseDeadline.bootID(), boot != currentBoot || uptime == nil else {
                return (until, since, uptime, boot)
            }
            let now = PauseDeadline.uptime()
            let deadline = PauseDeadline(wall: until, uptime: uptime, boot: boot, since: since)
            let rebased = now + deadline.remaining(wallNow: .now, uptimeNow: now, bootNow: currentBoot)
            saved["uptime"] = rebased; saved["boot"] = currentBoot
            defaults.set(saved, forKey: "pause")
            // The app can be force-quit immediately after this read.
            _ = defaults.synchronize()
            return (until, since, rebased, currentBoot)
        }
        set {
            if let newValue {
                var saved: [String: Any] = ["active": true, "since": newValue.since]
                saved["until"] = newValue.until
                saved["uptime"] = newValue.uptime; saved["boot"] = newValue.boot
                defaults.set(saved, forKey: "pause")
            } else { defaults.removeObject(forKey: "pause") }
        }
    }

    /// The tailnet's MagicDNS domain in use, learned once Tailscale is signed in: Tailscale's own (*.ts.net) as reported,
    /// any other (a Headscale base domain) only once the user accepted it. Kept in the sealed setup; none while Tailscale
    /// is off. Setting it reports the domain Tailscale names (nil: signed out or another server).
    var tsSuffix: String? {
        get {
            let h = setup.home
            guard setup.tailscale else { return nil }
            return Compiler.trustedStoredSuffix(h)
        }
        set {
            // A sign-out or another server: an old domain still waiting to move out of defaults (a launch with the keychain
            // locked) must not come back with the next launch.
            if newValue == nil { defaults.removeObject(forKey: "tsSuffix") }
            // Compared with the domain kept in Home, not with `tsSuffix`, which reads nil while the saved setup runs no
            // Tailscale: a report from an engine running Tailscale for a while (a speed test of an idle exit) must not
            // count as a new domain and undo the user's acceptance.
            let (accepted, offered) = Self.tsSuffix(reported: newValue, accepted: setup.home.tsSuffix, official: Compiler.officialTs(setup.home))
            if tsSuffixOffered != offered { tsSuffixOffered = offered }
            update { if $0.home.tsSuffix != accepted { $0.home.tsSuffixConfirmed = false }; $0.home.tsSuffix = accepted }
        }
    }
    /// A domain the control server names that isn't Tailscale's own, waiting for the user's yes (`acceptTsSuffix`).
    private(set) var tsSuffixOffered: String?

    /// The control server named an unusable domain instead of the one on offer: the offer goes, nothing else.
    func withdrawTsOffer() { if tsSuffixOffered != nil { tsSuffixOffered = nil } }

    func acceptTsSuffix(_ suffix: String) {
        // Only the domain still on offer: a server that changed it since must be asked about again.
        guard suffix == tsSuffixOffered else { return }
        tsSuffixOffered = nil
        update { $0.home.tsSuffix = suffix; $0.home.tsSuffixConfirmed = true }
    }

    /// Stops using an accepted domain that isn't Tailscale's own; it goes back on offer, so the next report of it asks
    /// again rather than taking it.
    func removeTsSuffix(_ suffix: String) {
        // The real setup first, if it can be opened now (as `update` does): the domain checked is the one the change
        // applies to. Only the domain the user saw: one the server changed since isn't theirs to remove here.
        reloadHeld()
        guard let next = Self.tsSuffix(removing: suffix, accepted: setup.home.tsSuffix, official: Compiler.officialTs(setup.home)) else { return }
        // Offered again only once the setup has stopped using it, never while it is still the accepted domain: saving can
        // bring the real setup back in place of the edited one.
        var removed = false
        update { if $0.home.tsSuffix == suffix { $0.home.tsSuffix = next.accepted; removed = true } }
        if removed, setup.home.tsSuffix == next.accepted { tsSuffixOffered = next.offered }
    }

    /// The accepted and offered domains after the user removes `suffix`; nil when that isn't the accepted domain, or is
    /// Tailscale's own (always used while Tailscale runs).
    nonisolated static func tsSuffix(removing suffix: String, accepted: String?, official: Bool = true) -> (accepted: String?, offered: String?)? {
        guard suffix == accepted, !(official && Compiler.tsSuffixIsTailscales(suffix)) else { return nil }
        return (nil, suffix)
    }

    /// The accepted and offered domains after Tailscale reports one. Another domain than the accepted one is no longer the
    /// tailnet's: it stops being used, and is offered unless it is Tailscale's own.
    nonisolated static func tsSuffix(reported: String?, accepted: String?, official: Bool = true) -> (accepted: String?, offered: String?) {
        guard let r = Compiler.tsSuffix(reported) else { return (nil, nil) }
        if official && Compiler.tsSuffixIsTailscales(r) || r == accepted { return (r, nil) }
        return (nil, r)
    }
    /// The user agreed to M-Lab's terms for speed tests (results, with the exit's IP address, are published).
    var mlabConsent: Bool {
        get { defaults.bool(forKey: "mlabConsent") }
        set { defaults.set(newValue, forKey: "mlabConsent") }
    }
    /// Speed tests run today, for M-Lab's limit of 40 a day per user.
    var testsToday: Int {
        get { defaults.string(forKey: "testsDay") == Self.today ? defaults.integer(forKey: "testsToday") : 0 }
        set { defaults.set(Self.today, forKey: "testsDay"); defaults.set(newValue, forKey: "testsToday") }
    }
    /// Only a random token goes on disk. The running engine decides which exit to restore.
    nonisolated enum NodeTestNote: Equatable, Sendable { case missing, legacy, unreadable, recorded(UUID) }
    private static let nodeTestFile = "ts-test.bin"
    private var nodeTestPath: String { dir.appending(path: Self.nodeTestFile).path }
    private enum NoteFile { case missing, regular, unsafe }
    private var noteFile: NoteFile {
        var info = stat()
        guard lstat(nodeTestPath, &info) == 0 else { return errno == ENOENT ? .missing : .unsafe }
        return info.st_mode & S_IFMT == S_IFREG ? .regular : .unsafe
    }

    /// Frequent status updates need no keychain access. Older builds understand the flag alone.
    var tsTestNode: Bool { defaults.bool(forKey: "tsTestNode") || noteFile != .missing }

    func nodeTestNote() -> NodeTestNote {
        switch noteFile {
        case .missing: return defaults.bool(forKey: "tsTestNode") ? .legacy : .missing
        case .unsafe: return .unreadable
        case .regular:
            guard let data = try? vault.open(Self.nodeTestFile), let id = UUID(uuidString: String(decoding: data, as: UTF8.self)),
                  data == Data(id.uuidString.utf8) else { return .unreadable }
            return .recorded(id)
        }
    }

    func beginNodeTest() -> NodeTestNote? {
        guard nodeTestNote() == .missing else { return nil }
        let id = UUID(), note = NodeTestNote.recorded(id)
        // Verify this recovery note survives a restart before authorizing a temporary exit.
        guard vault.write(Self.nodeTestFile, Data(id.uuidString.utf8)), vault.syncDirectory(), nodeTestNote() == note else {
            clearNodeTest(note)
            return nil
        }
        defaults.set(true, forKey: "tsTestNode")
        return note
    }

    @discardableResult
    func clearNodeTest(_ expected: NodeTestNote) -> Bool {
        let current = nodeTestNote()
        if current == .missing { return true }
        guard current == expected else { return false }
        forgetNodeTest()
        return !tsTestNode
    }

    /// Also used by an explicit identity reset. Never remove a directory or link.
    func forgetNodeTest() {
        switch noteFile {
        case .missing: break
        case .unsafe: return
        case .regular: guard unlink(nodeTestPath) == 0 else { return }
        }
        defaults.removeObject(forKey: "tsTestNode")
    }

    /// The extension still holds a sealed copy of the setup and a Tailscale identity that a sign-out asked it to erase,
    /// and it hasn't confirmed: every start erases first, and a tunnel still running isn't taken over. Not secret.
    var pendingErasures: [String?] {
        guard extensionWipePending else { return [] }
        // An older version only had the flag. Its sole account used the original record.
        guard let ids = defaults.stringArray(forKey: "tailscaleErasures") else { return [""] }
        return ids.contains("*") ? [nil] : ids
    }

    func oweErase(account: String?, preserveSubmission: Bool = false) {
        var ids = Set(pendingErasures.map { $0 ?? "*" })
        ids.insert(account ?? "*")
        defaults.set(ids.sorted(), forKey: "tailscaleErasures")
        noteExtensionWipe(preserveSubmission: preserveSubmission)
    }

    /// The account a sign-out that leaves the VPN on is erasing (`TailscaleSignOut`). Not an owed erase, which would hold
    /// back the very engine change that lets go of the account; on disk, so a quit or crash meanwhile owes it at the next
    /// launch (`oweRetiring`).
    private(set) var retiringErase: String?
    private static let retiringKey = "tailscaleRetiring"

    /// Turns the owed erase of [account] into a retiring one. False when anything else is owed too: that needs the VPN off.
    func retireErase(account: String) -> Bool {
        guard pendingErasures == [account] else { return false }
        // This record first: a crash between the two leaves both, never neither.
        defaults.set(account, forKey: Self.retiringKey)
        retiringErase = account
        extensionWipePending = false
        return true
    }

    /// The extension erased it, or it is owed again (`oweErase` first).
    func endRetiring() {
        defaults.removeObject(forKey: Self.retiringKey)
        retiringErase = nil
    }

    private static func oweRetiring(_ defaults: UserDefaults) {
        guard let account = defaults.string(forKey: retiringKey) else { return }
        let owed = defaults.bool(forKey: "extensionWipePending") ? defaults.stringArray(forKey: "tailscaleErasures") ?? [""] : []
        defaults.set(Set(owed + [account]).sorted(), forKey: "tailscaleErasures")
        defaults.set(true, forKey: "extensionWipePending")
        defaults.removeObject(forKey: retiringKey)
    }

    private var eraseRevision = 0
    var extensionWipePending: Bool {
        get { _ = eraseRevision; return defaults.bool(forKey: "extensionWipePending") }
        set {
            if newValue { oweErase(account: nil) }
            else {
                defaults.set(false, forKey: "extensionWipePending")
                defaults.removeObject(forKey: "tailscaleErasures")
                eraseRevision += 1
            }
        }
    }
    /// The user read what unbraid does with the app list and network traffic.
    var disclosed: Bool { didSet { defaults.set(disclosed, forKey: "disclosed") } }
    /// Terms acceptance is separate from the app-list disclosure for existing users.
    var termsAccepted: Bool {
        get { defaults.bool(forKey: "termsAccepted") }
        set { defaults.set(newValue, forKey: "termsAccepted") }
    }
    /// What the support card remembers (dates only), kept in defaults. Changed through `nudge(_:)`.
    private(set) var nudge: NudgeState { didSet { nudge.save(defaults) } }
    func nudge(_ change: (NudgeState) -> NudgeState) {
        let next = change(nudge)
        if next != nudge { nudge = next }
    }
    var tourPending: Bool {
        get { defaults.bool(forKey: "tourPending") }
        set { defaults.set(newValue, forKey: "tourPending") }
    }
    var safetyConnected: Bool {
        get { defaults.bool(forKey: "safetyConnected") }
        set { defaults.set(newValue, forKey: "safetyConnected") }
    }
    var safetyNever: Bool {
        get { defaults.bool(forKey: "safetyNever") }
        set { defaults.set(newValue, forKey: "safetyNever") }
    }
    var safetyUntil: Date { defaults.object(forKey: "safetyUntil") as? Date ?? .distantPast }
    var safetySnoozes: Int { defaults.integer(forKey: "safetySnoozes") }
    nonisolated static func safetyDue(connected: Bool, never: Bool, until: Date, now: Date, onDemand: Bool?, killSwitch: Bool?) -> Bool {
        connected && !never && now >= until && onDemand == false && killSwitch == false
    }
    func snoozeSafety(now: Date = .now) {
        let days = [3, 7, 14][min(max(safetySnoozes, 0), 2)]
        defaults.set(now.addingTimeInterval(Double(days) * 86400), forKey: "safetyUntil")
        defaults.set(safetySnoozes + 1, forKey: "safetySnoozes")
    }

    /// Record the full deletion before waiting for the VPN, so a quit can finish it at the next launch.
    /// Keep the current accounts and routes available until the stop, but queue the saved Tailscale clear now.
    func beginForgetAll() {
        forgetAllRequested = true
        persistForgetting()
        clearTailscaleSignOutCredentials()
    }

    /// Sign Out of Everything: accounts, setup and cached tunnels go from disk, not only from memory, kept copies of
    /// unreadable files included. Deleting needs no keychain, so a file held unopened since launch goes too. A deletion
    /// that fails is retried at every launch before anything is read; false = not everything is gone yet.
    func forgetAll() async -> Bool {
        withdrawPublication()
        tailscaleCredentialIdentity += 1
        tailscaleTimerIdentity += 1
        tailnetDNSIdentity += 1
        issuedTailscaleKey = nil
        invalidateTailscaleSubmission()
        pendingTailscaleKeyWrite?.revoke()
        pendingTailscaleKeyWrite = nil
        tailscaleKeyIntentID = nil
        tailscaleKeyPreflight = nil
        forgetEpoch += 1
        receiptState = nil
        receiptIncarnation = UUID()
        receiptDeparting = false
        widgetSetupReady = false
        for episode in renewalIDs.values { episode.departing.withLock { $0 = true } }
        renewalIDs.removeAll()
        signingOutRenewals.removeAll()
        localReceipts.removeAll()
        departures.removeAll()
        reservations.removeAll()
        preparations.removeAll()
        saveCleanups.removeAll()
        forgetting = Set(Self.credentialFiles)
        forgetAllRequested = false
        persistForgetting()
        held = []
        setupBlock = nil
        // Writes already queued run first; their completions no longer report on these values.
        for name in ["setup", "accounts"] { saveVersions[name, default: 0] += 1 }
        setupUnsaved = false; accountsUnsaved = false
        accounts = [:]
        setup = Setup(routes: [], defaultRoute: DIRECT)
        networks = NetworkRules(); networksHeld = false
        tsAccounts = TsAccounts(); tsAccountsHeld = false
        tsSuffix = nil
        let all = forgetting
        linksVersion += 1
        let linksAtForget = linksVersion
        let (failed, tempsRemoved) = await FileWork.shared.read { [dir, publicationLock] in
            let failed = Self.beforeCredentialWrite(publicationLock, or: all) { Self.delete(dir, all) }
            return (failed, Sealed.sweepTemps(dir))
        }
        // Not tried again later: a password the keychain wouldn't remove may stay (said with the warning).
        let secretsGone = Self.beforeCredentialWrite(publicationLock, or: false) { Socks5Secrets.remove(nil) }
        if linksVersion == linksAtForget && !failed.contains("links.bin") { linksOwed = false; defaults.removeObject(forKey: "linksCleanupPending") }
        // Written again meanwhile (a new sign-in): no longer this deletion's to finish.
        forgetting.formIntersection(failed)
        persistForgetting()
        return failed.isEmpty && tempsRemoved && secretsGone
    }

    /// Remove copies of unreadable credential files after the last sign-out, retrying failures at launch.
    func forgetBadCopies() async {
        let bad = Set(Self.credentialFiles.filter { $0.hasSuffix(".bad") })
        forgetting.formUnion(bad)
        persistForgetting()
        let failed = await FileWork.shared.read { [dir] in Self.delete(dir, bad) }
        forgetting.subtract(bad.subtracting(failed))
        persistForgetting()
    }

    nonisolated static func isFullDeletion(_ pending: Set<String>) -> Bool {
        let files = Set(credentialFiles)
        return pending == files || pending == files.subtracting([netbirdMapFile, "\(netbirdMapFile).bad"])
    }

    private func persistForgetting() {
        // A write or a smaller cleanup during the stop cannot withdraw the full deletion request.
        Self.persist(forgetAllRequested ? Set(Self.credentialFiles) : forgetting, defaults)
    }

    private nonisolated static let forgettingKey = "forgetAllPending"
    /// Everything that holds credentials: the setup, accounts, cached tunnels, the running tunnel's state, the record of
    /// what the extension sealed, the remembered networks, copies kept of unreadable ones, and a newer unbraid's setup
    /// and networks kept by Start Fresh.
    nonisolated static let credentialFiles = ["accounts.bin", "setup.bin", "links.bin", "running.bin", "sealed.bin", "airvpn-devices.bin", "networks.bin", "tailscale.bin", netbirdMapFile, receiptFile].flatMap { [$0, "\($0).bad"] } + ["setup.bin.newer", "networks.bin.newer", "tailscale.bin.newer"]
        + KeyRenewal.Provider.allCases.map(\.file)

    /// The files a deletion still has to finish. Earlier versions kept only "something is pending" (true): all of them.
    private nonisolated static func pending(_ defaults: UserDefaults) -> Set<String> {
        if let names = defaults.stringArray(forKey: forgettingKey) { return Set(names).intersection(credentialFiles) }
        return defaults.bool(forKey: forgettingKey) ? Set(credentialFiles) : []
    }

    private nonisolated static func persist(_ names: Set<String>, _ defaults: UserDefaults) {
        if names.isEmpty { defaults.removeObject(forKey: forgettingKey) } else { defaults.set(names.sorted(), forKey: forgettingKey) }
    }

    /// Deletes `names`; returns the ones that couldn't be. Every file is tried, whatever happened to the one before.
    private nonisolated static func delete(_ dir: URL, _ names: Set<String>) -> Set<String> {
        Set(names.filter { name in
            let url = dir.appending(path: name)
            guard FileManager.default.fileExists(atPath: url.path) else { return false }
            do { try FileManager.default.removeItem(at: url); return false } catch { Log.error("store: not deleted", facts: name); return true }
        })
    }

    private static var today: String { Date.now.formatted(.iso8601.year().month().day()) }

    /// Reads a sealed file. One that exists but won't open with a key that could be read (keychain reset, corruption) is
    /// kept as "<name>.bad" rather than silently replaced by defaults on the next write; one that couldn't be kept goes
    /// into [unkept], to be held. A keychain that can't be read says nothing about the file: it is held (see `held`),
    /// never copied.
    private nonisolated static func load<T: Decodable>(_ vault: Sealed, _ name: String, _ type: T.Type, _ dir: URL?, keyed: Bool = false) -> T? {
        var unkept: Set<String> = []
        return load(vault, name, type, dir, keyed: keyed, unkept: &unkept)
    }

    private nonisolated static func load<T: Decodable>(_ vault: Sealed, _ name: String, _ type: T.Type, _ dir: URL?, keyed: Bool,
                                                       unkept: inout Set<String>) -> T? {
        var blocked: SetupBlockObservation?
        return load(vault, name, type, dir, keyed: keyed, unkept: &unkept, blocked: &blocked)
    }

    /// [unkept]: damaged files that couldn't be kept as ".bad", to be held.
    /// [blocked]: a readable setup with an unsupported format or DNS policy; preserve the original without copying it.
    private nonisolated static func load<T: Decodable>(_ vault: Sealed, _ name: String, _ type: T.Type, _ dir: URL?, keyed: Bool,
                                                       unkept: inout Set<String>, blocked: inout SetupBlockObservation?,
                                                       netbirdSupported: Bool = Setup.netbirdSupported) -> T? {
        // `keyed` is asked before the read: a found key stays cached, so the read used it, and a key that turns up only
        // after a failed read can't make a healthy file look bad.
        if let data = vault.read(name) {
            let decoder = name == "setup.bin" || name == "tailscale.bin" ? Setup.trustedDecoder() : JSONDecoder()
            if name == "setup.bin" { decoder.userInfo[Setup.readNetbird] = netbirdSupported }
            do { return try SavedDecoding.$strict.withValue(true, operation: { try decoder.decode(type, from: data) }) }
            catch let reason as Setup.Newer {
                blocked = .init(reason: .newer(format: reason.format))
                return nil
            } catch is Setup.UnsupportedDNSRules {
                blocked = .init(reason: .unsupportedDNSRules, unsupportedReset: .init(digest: Data(SHA256.hash(data: data))))
                return nil
            }
            catch {}
            // It opens, but a value in it won't read: that value takes its default and the rest is used as it is (its
            // blocks among it), as before; the file is kept as ".bad" before a save may replace it. That copy is a best
            // effort: protection comes first, so a change is saved as before even if it couldn't be made.
            if let v = try? decoder.decode(type, from: data) {
                if !keepBad(dir, name) { Log.error("store: unreadable value, copy not kept", facts: name) }
                return v
            }
        }
        if keyed, let dir, FileManager.default.fileExists(atPath: dir.appending(path: name).path), !keepBad(dir, name) { unkept.insert(name) }
        return nil
    }

    /// Copies [name] to "<name>.bad"; a ".bad" an earlier incident left gives way, the file that won't read now is the
    /// newer one. False if it couldn't be kept.
    private nonisolated static func keepBad(_ dir: URL?, _ name: String) -> Bool {
        guard let dir else { return true }
        let bad = dir.appending(path: "\(name).bad")
        do {
            if FileManager.default.fileExists(atPath: bad.path) { try FileManager.default.removeItem(at: bad) }
            try FileManager.default.copyItem(at: dir.appending(path: name), to: bad)
            return true
        } catch { return false }
    }
}

/// Keep an unfinished provider operation outside the account blob. Recording an intent alone
/// must not change the running account fingerprint, its cached tunnels or its sign-out identity.
nonisolated struct KeyRenewal: Codable, Equatable, Sendable {
    enum Provider: String, Codable, CaseIterable, Sendable {
        case ivpn, airvpn
        var file: String { "renew-\(rawValue).bin" }
    }
    fileprivate final class Episode: Equatable, Sendable {
        let departing = Mutex(false)
        static func == (lhs: Episode, rhs: Episode) -> Bool { lhs === rhs }
    }
    struct Owner: Equatable, Sendable {
        let provider: Provider
        fileprivate let source: String
        fileprivate let incarnation: Episode
    }
    fileprivate struct Context: Equatable, Sendable {
        let owner: Owner
        let stamp: String
        let version: Int?
        let erase: Int
        let engine: [Int]
    }
    struct Reservation: Equatable, Sendable {
        private let token = UUID()
        fileprivate let context: Context
        fileprivate let expected: KeyRenewal?
    }
    struct Admission: Equatable, Sendable {
        let epoch: [Int]

        init?(epoch: [Int], phase: Snapshot.Phase, testing: Bool, busy: Bool, erasing: Bool) {
            guard !epoch.isEmpty, phase == .off, !testing, !busy, !erasing else { return nil }
            self.epoch = epoch
        }
    }

    enum Installation: Equatable, Sendable { case unverified, superseded, confirmed }
    enum Fact: Equatable, Sendable {
        case absent, unavailable, superseded
        case preparedHere(KeyRenewal), inherited(KeyRenewal), ready(KeyRenewal), installed(KeyRenewal)
    }
    enum Phase: String, Codable, Sendable { case prepared, requested, observed, ready }
    enum State: Equatable, Sendable { case missing, pending(KeyRenewal), unavailable }
    enum Change: Sendable {
        case inspect
        case begin(Data)
        case advance(KeyRenewal, Phase, Data)
        case ready(KeyRenewal, String)
        case finish(KeyRenewal)

        fileprivate var expected: KeyRenewal? {
            switch self {
            case .inspect, .begin: nil
            case .advance(let note, _, _), .ready(let note, _), .finish(let note): note
            }
        }
    }

    let id: UUID
    let provider: Provider
    let source: String
    let phase: Phase
    let payload: Data

    var replacement: String? {
        guard phase == .ready, !payload.isEmpty else { return nil }
        return String(data: payload, encoding: .utf8)
    }

    func matchesAccount(_ fingerprint: String) -> Bool {
        source == fingerprint || replacement.map(Running.fingerprint) == fingerprint
    }

    /// The caller checks the main-actor snapshot both before and after the file operation.
    /// A rename can succeed just before verification loses the keychain. Adopt that exact
    /// dictionary on retry, without rewriting it or disturbing any other provider.
    /// Until then the old account stays in memory. The caller must keep it fenced.
    fileprivate func install(original: [String: String], updated: [String: String], in vault: Sealed, publicationLock: PublicationLock?,
                             committing commit: (_ rename: () -> Bool) -> Bool) -> Bool {
        func saved() -> [String: String]? {
            guard let data = try? vault.open("accounts.bin"),
                  let accounts = try? JSONDecoder().decode([String: String].self, from: data) else { return nil }
            return Running.fingerprints(accounts)
        }
        guard commit({ true }), Self.read(provider, in: vault) == .pending(self), let disk = saved() else { return false }
        let target = Running.fingerprints(updated)
        if disk == target { return vault.syncDirectory() && saved() == target }
        guard disk == Running.fingerprints(original), let bytes = try? JSONEncoder().encode(updated),
              vault.replace("accounts.bin", with: bytes, committing: { rename in
                  withoutActuallyEscaping(rename) { rename in
                      Store.beforeCredentialWrite(publicationLock, or: false) { commit(rename) }
                  }
              }) else { return false }
        return vault.syncDirectory() && saved() == target
    }

    /// A specific transition from this account to no account, inside one serialized save.
    /// A later absence, even after reopening the app, cannot authorize a deletion.
    fileprivate final class Departure: Sendable {
        let provider: Provider
        let source: String
        private let expected: Mutex<State?>

        init(provider: Provider, source: String, receipt: KeyRenewal? = nil) {
            self.provider = provider
            self.source = source
            expected = Mutex(receipt.map(State.pending))
        }

        func matchingReceipt(in vault: Sealed) -> KeyRenewal? {
            guard let bytes = try? vault.open("accounts.bin"),
                  let accounts = try? JSONDecoder().decode([String: String].self, from: bytes),
                  let previous = accounts[provider.rawValue] else { return nil }
            let saved = Running.fingerprint(previous)
            let current = KeyRenewal.read(provider, in: vault)
            // A retry can only retire the exact receipt seen during the first verified attempt.
            return expected.withLock { expected in
                if saved == source, expected == nil { expected = current }
                guard case .pending(let receipt) = current, receipt.matchesAccount(source),
                      receipt.matchesAccount(saved) else { return nil }
                if expected == nil { expected = current }
                return expected == current ? receipt : nil
            }
        }
    }

    fileprivate func retireAfterDeparture(in vault: Sealed) -> Bool {
        guard vault.syncDirectory(), let bytes = try? vault.open("accounts.bin"),
              let accounts = try? JSONDecoder().decode([String: String].self, from: bytes),
              accounts[provider.rawValue] == nil else { return false }
        return remove(in: vault)
    }

    private func remove(in vault: Sealed) -> Bool {
        guard Self.read(provider, in: vault) == .pending(self),
              unlink(vault.dir.appending(path: provider.file).path) == 0 else { return false }
        let synced = vault.syncDirectory()
        return Self.read(provider, in: vault) == .missing && synced
    }

    static func read(_ provider: Provider, in vault: Sealed) -> State {
        var info = stat()
        let file = provider.file
        guard lstat(vault.dir.appending(path: file).path, &info) == 0 else { return errno == ENOENT ? .missing : .unavailable }
        guard info.st_mode & S_IFMT == S_IFREG, let bytes = try? vault.open(file),
              let note = try? JSONDecoder().decode(Self.self, from: bytes), note.provider == provider,
              !note.payload.isEmpty, note.phase != .ready || note.replacement != nil else { return .unavailable }
        return .pending(note)
    }

    /// A single FileWork operation, including the read-back. The account must already have been
    /// saved. A locked keychain or a record from another account cannot look like a fresh start.
    fileprivate static func apply(_ change: Change, to owner: Owner, in vault: Sealed) -> State {
        guard !owner.incarnation.departing.withLock({ $0 }), let data = try? vault.open("accounts.bin"),
              let accounts = try? JSONDecoder().decode([String: String].self, from: data),
              let account = accounts[owner.provider.rawValue], Running.fingerprint(account) == owner.source else { return .unavailable }
        let file = owner.provider.file
        let current = read(owner.provider, in: vault)
        if case .pending(let note) = current, note.source != owner.source,
           note.replacement.map(Running.fingerprint) != owner.source { return .unavailable }
        let next: Self
        switch change {
        case .inspect:
            return current
        case .begin(let payload):
            guard current == .missing else { return .unavailable }
            next = Self(id: UUID(), provider: owner.provider, source: owner.source, phase: .prepared, payload: payload)
        case .advance(let expected, let phase, let payload):
            guard current == .pending(expected) else { return .unavailable }
            let decoder = JSONDecoder()
            let candidate = owner.provider == .ivpn ? try? decoder.decode(Ivpn.Pending.self, from: expected.payload) : nil
            switch (expected.phase, phase) {
            case (.prepared, .requested), (.requested, .observed): break
            case (.prepared, .observed), (.observed, .observed):
                guard candidate != nil else { return .unavailable }
            default: return .unavailable
            }
            if var candidate {
                guard let updated = try? decoder.decode(Ivpn.Pending.self, from: payload),
                      candidate.unconfirmed != true || updated.unconfirmed == true,
                      expected.phase != phase || (candidate.unconfirmed != true && updated.unconfirmed == true) else {
                    return .unavailable
                }
                candidate.unconfirmed = updated.unconfirmed
                guard candidate == updated else { return .unavailable }
            }
            next = Self(id: expected.id, provider: owner.provider, source: owner.source, phase: phase, payload: payload)
        case .ready(let expected, let replacement):
            guard current == .pending(expected),
                  expected.phase == .requested || expected.phase == .observed
                      || (owner.provider == .ivpn && expected.phase == .prepared),
                  Running.fingerprint(replacement) != owner.source else { return .unavailable }
            next = Self(id: expected.id, provider: owner.provider, source: owner.source, phase: .ready, payload: Data(replacement.utf8))
        case .finish(let expected):
            guard current == .pending(expected),
                  expected.phase != .ready || expected.replacement.map(Running.fingerprint) == owner.source,
                  vault.syncDirectory(), expected.remove(in: vault) else { return .unavailable }
            return .missing
        }
        guard !next.payload.isEmpty, let bytes = try? JSONEncoder().encode(next),
              vault.write(file, bytes), vault.syncDirectory(),
              read(owner.provider, in: vault) == .pending(next) else { return .unavailable }
        return .pending(next)
    }
}

/// Proxy server passwords: one item each in the app's keychain (the app group's data-protection keychain, where the
/// storage key is, `Sealed`), named by `Socks5Profile.item`. Never in a sealed file, a backup without keys or a log.
/// Evidence from the owner of the explicit sign-in attempt. A caller must obtain this independently of setup
/// flags, including proof that no enrolled, paused or recovery identity needs the key.
nonisolated struct PendingTailscaleKeyProof: Equatable, Sendable {
    let owner: UUID
    let identity: UUID
    let engineEpoch: [Int]
    let controller: String?
    let keyFingerprint: String
}

nonisolated struct PendingTailscaleKeyIntent: Sendable {
    fileprivate let id: UUID
    fileprivate let proof: PendingTailscaleKeyProof
    fileprivate let source: Setup
    fileprivate let accounts: [String: String]
    fileprivate let setupVersion: Int?
    fileprivate let accountVersion: Int?
    fileprivate let eraseEpoch: Int
    fileprivate let seed: String?
}

nonisolated enum PendingTailscaleKeyResult: Equatable, Sendable {
    case unchanged, verified, superseded, unconfirmed
}

nonisolated struct PendingTailscaleKeyResolution: Equatable, Sendable {
    let nonce: UUID
    let operation: UUID
    let historicalProof: PendingTailscaleKeyProof
    let encryptedPredecessorDigest: Data
    fileprivate let edit: Int
    fileprivate let version: Int?

    fileprivate func matches(_ retirement: PendingTailscaleKeyRetirement?) -> Bool {
        guard let retirement else { return false }
        return retirement.nonce == nonce && retirement.operation == operation && retirement.historicalProof == historicalProof
            && retirement.encryptedPredecessorDigest == encryptedPredecessorDigest
    }
}

/// Evidence from an independent owner of the pending-only credential. A challenge describes what must be attested.
/// Reading one from the Store does not attest it. Only synthetic tests currently provide this witness.
nonisolated struct PendingTailscaleKeyRetirement: Equatable, Sendable {
    let nonce: UUID
    let operation: UUID
    let historicalProof: PendingTailscaleKeyProof
    let encryptedPredecessorDigest: Data
}

nonisolated enum PendingTailscaleKeyInspection: Equatable, Sendable {
    case predecessor(PendingTailscaleKeyResolution), clearedTarget, unavailable
}

nonisolated enum PendingTailscaleKeyResolutionResult: Equatable, Sendable {
    case refused, uncertain, persisted
}

/// Actor-owned bookkeeping plus a short, thread-safe revocation flag. Disk operations have no access to the
/// actor-owned fields and never wait for the actor while holding the file queue.
private nonisolated final class PendingTailscaleKeyWrite: Sendable {
    @MainActor var writing = false
    @MainActor var attemptedTarget: Data?
    @MainActor var inspecting = false
    @MainActor var resolution: PendingTailscaleKeyResolution?
    @MainActor private var binding: Binding
    private let predecessor: Sealed.Snapshot
    private let operation: UUID
    let eraseEpoch: Int
    private let originalAccounts: [String: String]
    private let proof: PendingTailscaleKeyProof
    private let witness: @Sendable () -> PendingTailscaleKeyProof?
    private struct Changes {
        var revision = 0
        var setupEdit = 0
        var resolutionInvalidated = false
    }
    private let changes = Mutex(Changes())

    struct Binding: Equatable {
        private let fields: [Data?]
        init(_ home: Home) {
            fields = [home.tsAccount, home.tsAuthKey, home.tsControlUrl, home.tsEnrolled, home.tsMethod?.rawValue].map { $0.map { Data($0.utf8) } }
        }
    }

    @MainActor
    init(predecessor: Sealed.Snapshot, intent: PendingTailscaleKeyIntent,
         witness: @escaping @Sendable () -> PendingTailscaleKeyProof?, binding: Home) {
        self.predecessor = predecessor
        self.operation = intent.id
        self.eraseEpoch = intent.eraseEpoch
        self.originalAccounts = intent.accounts
        self.proof = intent.proof
        self.witness = witness
        self.binding = Binding(binding)
    }

    @MainActor
    func noteBinding(_ home: Home) {
        let new = Binding(home)
        if new != binding {
            binding = new
            revoke()
        }
    }

    func revoke() {
        changes.withLock {
            $0.revision += 1
            $0.resolutionInvalidated = true
        }
    }

    func invalidateResolution() { changes.withLock { $0.resolutionInvalidated = true } }
    func noteSetupEdit() { changes.withLock { $0.setupEdit += 1 } }
    var revision: Int { changes.withLock { $0.revision } }
    var resolutionEdit: Int? {
        changes.withLock { $0.revision != 0 && !$0.resolutionInvalidated ? $0.setupEdit : nil }
    }
    var hasAuthority: Bool {
        guard revision == 0 else { return false }
        let current = witness()
        return changes.withLock {
            if current != proof && $0.revision == 0 { $0.revision += 1 }
            return $0.revision == 0
        }
    }

    func challenge(edit: Int, version: Int?) -> PendingTailscaleKeyResolution {
        .init(nonce: UUID(), operation: operation, historicalProof: proof,
              encryptedPredecessorDigest: Data(SHA256.hash(data: predecessor.ciphertext)), edit: edit, version: version)
    }

    static func encode(_ setup: Setup) -> Data? {
        let encoder = Setup.trustedEncoder(includeProfileSalt: true)
        encoder.outputFormatting = .sortedKeys
        return try? encoder.encode(setup)
    }

    private static func canonical(_ bytes: Data) -> Data? {
        guard let object = try? JSONSerialization.jsonObject(with: bytes),
              let ordered = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]),
              memberCount(bytes) == memberCount(ordered) else { return nil }
        return ordered
    }

    /// Canonicalization silently merges duplicate object keys. Only count member separators outside strings.
    private static func memberCount(_ bytes: Data) -> Int {
        var count = 0, quoted = false, escaped = false
        for byte in bytes {
            if escaped { escaped = false; continue }
            if quoted && byte == 92 { escaped = true; continue }
            if byte == 34 { quoted.toggle() }
            if !quoted && byte == 58 { count += 1 }
        }
        return count
    }

    static func preflight(_ intent: PendingTailscaleKeyIntent, in vault: Sealed) -> Sealed.Snapshot? {
        do {
            guard let file = try vault.openSnapshot("setup.bin"), let expected = encode(intent.source),
                  let known = canonical(expected), canonical(file.plaintext) == known else { return nil }
            return accountsMatch(intent.accounts, in: vault) ? file : nil
        } catch { return nil }
    }

    private static func accountsMatch(_ expected: [String: String], in vault: Sealed) -> Bool {
        do {
            guard let raw = try vault.open("accounts.bin") else { return expected.isEmpty }
            guard canonical(raw) != nil else { return false }
            let accounts = try JSONDecoder().decode([String: String].self, from: raw)
            return Running.fingerprints(accounts) == expected
        } catch { return false }
    }

    struct Attempt: Sendable {
        var renamed = false
        var verified = false
    }

    enum Side: Equatable, Sendable { case predecessor, clearedTarget, unavailable }

    func inspect(target: Data?, in vault: Sealed) -> Side {
        guard Self.accountsMatch(originalAccounts, in: vault),
              let disk = try? vault.openSnapshot("setup.bin") else { return .unavailable }
        if disk.ciphertext == predecessor.ciphertext { return .predecessor }
        // This is only a storage fact. Existing Retry can verify a known keyless target without a new removal.
        return disk.plaintext == target ? .clearedTarget : .unavailable
    }

    func writeConfirmed(_ desired: Data, resolution: PendingTailscaleKeyResolution,
                        witness: () -> PendingTailscaleKeyRetirement?, in vault: Sealed, publicationLock: PublicationLock?,
                        cancelled: () -> Bool) -> Attempt {
        func current() -> Bool {
            resolution.matches(witness()) && resolutionEdit == resolution.edit && !cancelled()
        }
        guard current(), inspect(target: nil, in: vault) == .predecessor else { return Attempt() }
        guard vault.replace("setup.bin", with: desired, committing: { rename in
            Store.beforeCredentialWrite(publicationLock, or: false) {
                inspect(target: nil, in: vault) == .predecessor && vault.contains(predecessor, named: "setup.bin") && current() && rename()
            }
        }) else { return Attempt() }
        let verified = vault.syncDirectory() && (try? vault.open("setup.bin")) == desired
        return Attempt(renamed: true, verified: verified)
    }

    func write(_ desired: Data, previousTarget: Data?, explicitKey: Bool, revision: Int,
               accounts: [String: String], in vault: Sealed, publicationLock: PublicationLock?, cancelled: borrowing Mutex<Bool>) -> Attempt {
        guard Self.accountsMatch(accounts, in: vault), let disk = try? vault.open("setup.bin") else { return Attempt() }
        let isKnownTarget = disk == previousTarget
        // Retry may verify or save against a known target, but it never writes through foreign bytes.
        guard isKnownTarget || (disk == predecessor.plaintext && (hasAuthority || explicitKey)),
              revision == self.revision, !cancelled.withLock({ $0 }) else { return Attempt() }
        let changed = disk != desired
        if changed, !vault.replace("setup.bin", with: desired, committing: { rename in
            Store.beforeCredentialWrite(publicationLock, or: false, rename)
        }) { return Attempt() }
        let verified = vault.syncDirectory() && (try? vault.open("setup.bin")) == desired
        return Attempt(renamed: changed, verified: verified)
    }
}

nonisolated enum Socks5Secrets {
    private static func query(_ item: String?) -> [String: Any] {
        var q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "app.unbraid.socks5",
                                kSecUseDataProtectionKeychain as String: true, kSecAttrAccessGroup as String: AppGroup.id]
        if let item { q[kSecAttrAccount as String] = item }
        return q
    }

    /// Nil when there is none, or the keychain can't be read now: the route then waits for it.
    static func password(_ item: String) -> String? {
        var out: CFTypeRef?
        guard SecItemCopyMatching(query(item).merging([kSecReturnData as String: true]) { $1 } as CFDictionary, &out) == errSecSuccess,
              let data = out as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    /// The passwords of [setup]'s proxy servers that can be read now, by item.
    static func passwords(_ setup: Setup) -> [String: String] {
        let items = Set(setup.routes.compactMap { $0.socks5?.username == nil ? nil : $0.socks5?.item })
        return Dictionary(uniqueKeysWithValues: items.compactMap { i in password(i).map { (i, $0) } })
    }

    /// The items of [setup]'s proxy servers whose password can be read now.
    static func held(_ setup: Setup) -> Set<String> { Set(passwords(setup).keys) }

    /// Stores [password] as [item]'s, or removes it (nil); false when the keychain didn't take the change.
    ///
    /// The value is changed in place first and the item added only when it isn't there: nothing is removed before the new
    /// password is stored, so a refused write, a locked keychain or a crash between the two leaves the old password rather
    /// than none, and the route with it.
    @discardableResult
    static func set(_ item: String, _ password: String?) -> Bool {
        guard let password else { return remove(item) }
        let data = Data(password.utf8)
        switch SecItemUpdate(query(item) as CFDictionary, [kSecValueData as String: data] as CFDictionary) {
        case errSecSuccess: return true
        case errSecItemNotFound:
            var add = query(item)
            add[kSecValueData as String] = data
            add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            return SecItemAdd(add as CFDictionary, nil) == errSecSuccess
        default: return false
        }
    }

    /// Removes [item]'s password, or with nil every one (Sign Out of Everything). Without the app group's entitlement (a
    /// test run) none can exist.
    static func remove(_ item: String?) -> Bool {
        [errSecSuccess, errSecItemNotFound, errSecMissingEntitlement].contains(SecItemDelete(query(item) as CFDictionary))
    }

}
