import Foundation

/// Dormant provider renewal dispatch. A connect may start renewal; a health check may finish it.
@MainActor
enum RenewalRun {
    enum Result: Equatable {
        case disabled, installed, notAdmitted, notDue, stale, busy, storageFailure
        case lostReply, refused, accountProblem, unusableSuccess
    }

    enum Feature {
        case configured
        #if UNBRAID_TESTS
        case enabledForTesting
        #endif
    }

    static func usedProviders(in setup: Setup) -> Set<String> {
        let active = setup.activeRoutes
        // Separate Via tunnels are already active routes. Native Via uses the entry without its own tunnel.
        let nativeEntries = active.compactMap { route in
            route.viaNative && setup.viaProblem(route) == nil ? setup.route(route.via) : nil
        }
        return Set((active + nativeEntries).lazy.filter { !$0.imported }.map(\.loc.provider))
    }

    static func runScheduled(_ trigger: RenewalSchedule.Trigger, store: Store) async {
        await runScheduled(trigger, store: store) { provider, reason in
            // The extension has no production renewal-withdrawal command yet. A running revision,
            // a missing seal or a saved renewal receipt cannot establish admission.
            _ = await dispatch(provider, store: store, trigger: reason, admission: { .unavailable })
        }
    }

    static func runScheduled(_ trigger: RenewalSchedule.Trigger, store: @autoclosure () -> Store,
                             feature: Feature = .configured,
                             dispatch run: (KeyRenewal.Provider, RenewalSchedule.Trigger) async -> Void) async {
        switch feature {
        case .configured:
            guard NewKeyMenu.enabled else { return }
        #if UNBRAID_TESTS
        case .enabledForTesting:
            break
        #endif
        }
        guard !Task.isCancelled else { return }
        let saved = store()
        let setup = saved.setup
        let accounts = saved.accounts
        let used = usedProviders(in: setup)
        for provider in KeyRenewal.Provider.allCases where used.contains(provider.rawValue) {
            guard !Task.isCancelled, saved.setup == setup else { return }
            guard let account = accounts[provider.rawValue], saved.accounts[provider.rawValue] == account else { continue }
            await run(provider, trigger)
        }
    }

    /// Connection's scheduled entry for one provider. The caller must present current permission for
    /// this account and attempt from the authenticated extension, with On Demand suspended and the
    /// old staged copies withdrawn. A storage receipt or an interrupted-write reconciliation alone
    /// grants no permission. The runners recheck admission across waits and leave uncertain writes
    /// for the next eligible call to reconcile.
    static func dispatch(_ provider: KeyRenewal.Provider, store: Store, trigger: RenewalSchedule.Trigger,
                         admission: () -> RenewalGateOutcome<KeyRenewal.Admission>,
                         clock: () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) },
                         airvpn: @autoclosure () -> AirVpn = AirVpn(),
                         kyber: @autoclosure () -> any Ivpn.Kyber = Ivpn().kyber,
                         keys: (() throws -> Ivpn.Pending)? = nil,
                         sendIvpn: ((Ivpn.RenewalRequest) async -> Ivpn.RenewalReply)? = nil,
                         feature: Feature = .configured) async -> Result {
        switch feature {
        case .configured:
            guard NewKeyMenu.enabled else { return .disabled }
        #if UNBRAID_TESTS
        case .enabledForTesting:
            break
        #endif
        }
        guard !Task.isCancelled else { return .notAdmitted }
        let schedule = store.setup.renewalInterval(for: provider.rawValue)
        switch provider {
        case .ivpn:
            let exchange = kyber()
            return await ivpn(store: store, air: .shared, schedule: schedule, trigger: trigger, admission: admission,
                              clock: clock, keys: keys ?? {
                                  let kem = try exchange.keyPair()
                                  let wg = WgKeys.generate()
                                  return Ivpn.Pending(privateKey: wg.privateKey, publicKey: wg.publicKey,
                                                      kemPublic: kem.public, kemPrivate: kem.private)
                              }, kyber: exchange, send: sendIvpn ?? { await sendIvpnRequest($0) })
        case .airvpn:
            return await self.airvpn(store: store, provider: airvpn(), schedule: schedule, trigger: trigger,
                                     admission: admission, clock: clock)
        }
    }

    nonisolated static func ivpnHTTPRequest(path: String, body: Data) throws -> URLRequest {
        guard let url = URL(string: "https://api.ivpn.net" + path) else { throw Fail("Invalid IVPN URL") }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = body
        return request
    }

    static func sendIvpnRequest(_ request: Ivpn.RenewalRequest,
                                transmit: (URLRequest) async throws -> (Int, Data) = transmitIvpn) async -> Ivpn.RenewalReply {
        do {
            let (status, body) = try await transmit(ivpnHTTPRequest(path: request.path, body: request.body))
            return .response(status: status, body: body)
        } catch {
            return .noReply
        }
    }

    @concurrent nonisolated private static func transmitIvpn(_ request: URLRequest) async throws -> (Int, Data) {
        #if DEBUG
        try PerfFake.offline()
        #endif
        let (bytes, response) = try await rawSession.bytes(for: request)
        var data = Data()
        for try await byte in bytes {
            data.append(byte)
            if data.count > 1 << 20 { throw Fail("Response too large") }
        }
        return ((response as? HTTPURLResponse)?.statusCode ?? 0, data)
    }

    static func ivpn(store: Store, air: AirCleanup, schedule: RenewalSchedule,
                     trigger: RenewalSchedule.Trigger, admission: () -> RenewalGateOutcome<KeyRenewal.Admission>,
                     clock: () -> Int64, keys: () throws -> Ivpn.Pending, kyber: any Ivpn.Kyber,
                     send: (Ivpn.RenewalRequest) async -> Ivpn.RenewalReply) async -> Result {
        guard Lifecycle.holds("ivpn", setup: store.setup, linked: nil) else { return .notDue }
        let gate = admission()
        guard case .entered(let entry) = gate, !Task.isCancelled else {
            return gate == .busy ? .busy : .notAdmitted
        }
        guard let blob = store.accounts["ivpn"] else { return .notDue }
        guard let owner = store.renewalOwner(.ivpn), let account = try? Ivpn.account(blob) else { return .notAdmitted }
        // A pending change imported from Android belongs to that device.
        guard account.pending == nil else { return .notDue }

        func eligible() -> KeyRenewal.Admission? {
            guard !Task.isCancelled, !store.unsaved, !store.extensionWipePending,
                  admission() == .entered(entry) else { return nil }
            return entry
        }
        func epoch() -> [Int] { eligible()?.epoch ?? [] }
        func changed() -> Result { admission() == .busy ? .busy : .stale }

        let fact = await store.observeRenewal(owner, air: air, admission: eligible)
        guard eligible() != nil else { return changed() }
        let before: KeyRenewal
        let fresh: Bool
        switch fact {
        case .unavailable: return .notAdmitted
        case .superseded: return .stale
        case .ready(let note):
            return await install(note, owner: owner, store: store, epoch: epoch)
        case .installed(let note):
            return await finish(note, owner: owner, store: store, epoch: epoch)
        case .absent:
            let now = Date(timeIntervalSince1970: Double(clock()) / 1000)
            let last = Date(timeIntervalSince1970: Double(account.keyAt ?? 0) / 1000)
            guard RenewalSchedule.allows(trigger, pending: false, pendingPostponed: false,
                                         missingQuantumKey: account.psk == nil, last: last, now: now,
                                         every: schedule) else { return .notDue }
            guard var candidate = try? keys(),
                  (try? Ivpn.renewalRequest(account: account, candidate: candidate)) != nil else { return .unusableSuccess }
            candidate.unconfirmed = nil
            guard let payload = try? JSONEncoder().encode(candidate) else { return .storageFailure }
            guard eligible() != nil else { return changed() }
            guard case .pending(let prepared) = await store.renewal(owner, .begin(payload), engineEpoch: epoch) else {
                return .storageFailure
            }
            before = prepared
            fresh = true
        case .preparedHere(let note), .inherited(let note):
            before = note
            // A preparation can still be local after a lost reply. Only this run's begin makes it fresh.
            fresh = false
        }

        // Android's finish-only round replays an unfinished request unless a previous replay was postponed.
        guard trigger == .connect || (!fresh && before.phase != .observed) else { return .notDue }
        guard let candidate = try? JSONDecoder().decode(Ivpn.Pending.self, from: before.payload),
              let request = try? Ivpn.renewalRequest(account: account, candidate: candidate) else { return .unusableSuccess }
        guard eligible() != nil else { return changed() }
        guard let claim = store.reserveRenewal(owner, expecting: before, engine: entry.epoch) else { return .stale }

        func stillPending() async -> Bool {
            let current = await store.reconcileRenewal(claim, engine: epoch)
            return eligible() != nil && (current == .preparedHere(before) || current == .inherited(before))
        }

        let reply: Ivpn.RenewalReply
        do {
            defer { store.releaseRenewal(claim) }
            guard await stillPending() else { return changed() }
            reply = await send(request)
            guard await stillPending() else { return changed() }
        }

        // Every change compares the exact receipt and account again when it writes.
        func advance(_ phase: KeyRenewal.Phase, _ payload: Data) async -> Bool {
            guard eligible() != nil else { return false }
            if case .pending = await store.renewal(owner, .advance(before, phase, payload), engineEpoch: epoch) {
                return true
            }
            return false
        }

        func acknowledgeUnusable() async -> Bool {
            if before.phase == .observed && candidate.unconfirmed == true { return true }
            var marked = candidate
            marked.unconfirmed = true
            // Keep the original payload when already marked. The candidate's four keys never change.
            guard let payload = candidate.unconfirmed == true ? before.payload : try? JSONEncoder().encode(marked) else {
                return false
            }
            if fresh, await advance(.requested, payload) { return true }
            // Inherited preparations cannot advance to requested. Postpone until a connect can replay.
            return await advance(.observed, payload)
        }

        switch Ivpn.renewalOutcome(reply, account: account, candidate: candidate, kyber: kyber, now: clock()) {
        case .success(let replacement):
            guard eligible() != nil else { return changed() }
            guard case .pending(let ready) = await store.renewal(owner, .ready(before, JSON.encode(replacement)),
                                                                 engineEpoch: epoch) else {
                _ = await acknowledgeUnusable()
                return .storageFailure
            }
            return await install(ready, owner: owner, store: store, epoch: epoch)
        case .permanentRefusal(let discardable):
            if fresh && discardable {
                let result = await finish(before, owner: owner, store: store, epoch: epoch)
                if result != .installed { return result }
            } else if !fresh && before.phase != .observed {
                guard await advance(.observed, before.payload) else { return .storageFailure }
            }
            return .refused
        case .unusableSuccess:
            return await acknowledgeUnusable() ? .unusableSuccess : .storageFailure
        case .lostReply: return .lostReply
        case .busy: return .busy
        case .accountProblem:
            // Signed out: keep the key for a connect to finish, and leave health rounds alone (as Android).
            if before.phase != .observed { _ = await advance(.observed, before.payload) }
            return .accountProblem
        }
    }

    nonisolated struct AirPending: Codable {
        let deviceID: String
        let startedAt: Int64
        var observedKey: String?
        var accountFingerprint: String?
    }

    static func airvpn(store: Store, provider: AirVpn, schedule: RenewalSchedule, trigger: RenewalSchedule.Trigger,
                       admission: () -> RenewalGateOutcome<KeyRenewal.Admission>, clock: () -> Int64) async -> Result {
        guard Lifecycle.holds("airvpn", setup: store.setup, linked: nil),
              let blob = store.accounts["airvpn"] else { return .notDue }
        guard let account = try? JSONDecoder().decode(AirVpn.RenewalAccount.self, from: Data(blob.utf8)) else {
            return .accountProblem
        }
        let outgoing = account.credentials
        guard outgoing.ownDevice == true, (account.renewing ?? 0) == 0,
              let key = outgoing.apiKey, key.wholeMatch(of: /[0-9a-fA-F]{64}/) != nil,
              let id = outgoing.deviceId, !id.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            return .notDue
        }
        guard let oldKey = outgoing.deviceKey?.trimmingCharacters(in: .whitespacesAndNewlines),
              AirVpn.derivedPublicKey(outgoing.privateKey) == oldKey else { return .accountProblem }

        let gate = admission()
        guard case .entered(let entry) = gate, !Task.isCancelled,
              let owner = store.renewalOwner(.airvpn) else { return gate == .busy ? .busy : .notAdmitted }
        let stamp = store.setupStamp
        func epoch() -> [Int] {
            guard !Task.isCancelled, !store.unsaved, !store.extensionWipePending,
                  admission() == .entered(entry) else { return [] }
            return entry.epoch
        }
        func changed() -> Result { admission() == .busy ? .busy : .stale }
        let journal = provider.journal
        let fact = await store.observeRenewal(owner, air: journal) { epoch().isEmpty ? nil : entry }
        guard !epoch().isEmpty else { return changed() }
        if fact == .unavailable { return .notAdmitted }
        if fact == .superseded { return .stale }
        if fact == .absent, trigger == .healthCheck { return .notDue }
        let item = AirCleanup.Record(key: key, id: id)
        guard let hold = await journal.reserveRenewal(item, receiptBacked: fact != .absent) else { return .busy }
        let now = clock()

        func current() -> Bool {
            !epoch().isEmpty && store.renewalOwner(.airvpn) == owner && store.setupStamp == stamp
        }

        func matches(_ expected: KeyRenewal?) async -> Bool {
            guard await journal.ownsRenewal(hold), current(),
                  let claim = store.reserveRenewal(owner, expecting: expected, engine: entry.epoch) else { return false }
            defer { store.releaseRenewal(claim) }
            let actual = await store.reconcileRenewal(claim, engine: epoch)
            guard current() else { return false }
            guard let expected else { return actual == .absent }
            return actual == .preparedHere(expected) || actual == .inherited(expected)
        }

        func run() async -> Result {
            guard current() else { return changed() }
            do {
                var note: KeyRenewal
                var pending: AirPending
                switch fact {
                case .unavailable, .superseded: return .stale
                case .ready(let ready): return await install(ready, owner: owner, store: store, epoch: epoch)
                case .installed(let ready): return await finish(ready, owner: owner, store: store, epoch: epoch)
                case .preparedHere(let saved), .inherited(let saved):
                    guard let decoded = try? JSONDecoder().decode(AirPending.self, from: saved.payload),
                          decoded.deviceID == id, decoded.startedAt > 0,
                          decoded.accountFingerprint == nil || decoded.accountFingerprint == item.accountFingerprint,
                          (saved.phase == .observed) == (decoded.observedKey != nil) else { return .storageFailure }
                    note = saved
                    pending = decoded
                case .absent:
                    let last = Date(timeIntervalSince1970: Double(account.keyAt ?? 0) / 1000)
                    let date = Date(timeIntervalSince1970: Double(now) / 1000)
                    guard now > 0, RenewalSchedule.due(last: last, now: date, every: schedule) else { return .notDue }
                    guard await matches(nil) else { return changed() }
                    let device = try await provider.renewalDevice(item)
                    guard await matches(nil) else { return changed() }
                    guard let device else { return .accountProblem }
                    guard AirVpn.listedRenewalKey(device) == oldKey else { return .stale }
                    pending = AirPending(deviceID: id, startedAt: now, accountFingerprint: item.accountFingerprint)
                    let payload = try JSONEncoder().encode(pending)
                    guard case .pending(let prepared) = await store.renewal(owner, .begin(payload), engineEpoch: epoch),
                          await journal.recordedRenewal(hold),
                          current(),
                          case .pending(let requested) = await store.renewal(owner, .advance(prepared, .requested, payload),
                                                                            engineEpoch: epoch) else { return .storageFailure }
                    guard await matches(requested) else { return changed() }
                    let reply = await provider.requestRenewal(.init(deviceID: id), key: key)
                    guard await matches(requested) else { return changed() }
                    switch reply {
                    case .queued: note = requested
                    case .lostReply: return .lostReply
                    case .refused: return .refused
                    case .busy: return .busy
                    case .accountProblem: return .accountProblem
                    }
                }

                var retriedGenerator = false
                let checks = trigger == .healthCheck ? 1 : 11
                for check in 0..<checks {
                    guard await matches(note) else { return changed() }
                    let device = try await provider.renewalDevice(item)
                    guard await matches(note) else { return changed() }
                    guard let device else { return .accountProblem }
                    let listed = AirVpn.listedRenewalKey(device)
                    if let listed, listed != oldKey, note.phase != .prepared,
                       pending.observedKey == nil || pending.observedKey == listed {
                        if pending.observedKey == nil {
                            pending.observedKey = listed
                            let payload = try JSONEncoder().encode(pending)
                            guard case .pending(let observed) = await store.renewal(owner, .advance(note, .observed, payload),
                                                                                   engineEpoch: epoch) else { return .storageFailure }
                            note = observed
                        }
                        guard await matches(note) else { return changed() }
                        do {
                            let replacement = try await provider.renewedConfig(item, device: device, observedKey: listed,
                                                                              outgoing: outgoing, now: now) {
                                guard await matches(note) else { throw CancellationError() }
                            }
                            guard await matches(note) else { return changed() }
                            guard case .pending(let ready) = await store.renewal(owner, .ready(note, replacement),
                                                                                engineEpoch: epoch) else { return .storageFailure }
                            return await install(ready, owner: owner, store: store, epoch: epoch)
                        } catch AirVpn.RenewalConfigError.staleGenerator {
                            guard !retriedGenerator, check + 1 < checks else { return .unusableSuccess }
                            retriedGenerator = true
                        } catch {
                            guard current() else { return changed() }
                            return error is AuthError ? .accountProblem : .unusableSuccess
                        }
                    } else {
                        if retriedGenerator { return .unusableSuccess }
                        if listed == oldKey, pending.observedKey == nil, now > pending.startedAt,
                           now - pending.startedAt > 3_600_000 {
                            let result = await finish(note, owner: owner, store: store, epoch: epoch)
                            return result == .installed ? .refused : result
                        }
                    }
                    if check + 1 < checks { try await provider.pause() }
                }
                return .lostReply
            } catch {
                guard current() else { return changed() }
                return error is AuthError ? .accountProblem : .lostReply
            }
        }

        let result = await run()
        return await journal.releaseRenewal(hold) ? result : .stale
    }

    private static func install(_ ready: KeyRenewal, owner: KeyRenewal.Owner, store: Store,
                                epoch: @MainActor () -> [Int]) async -> Result {
        guard !epoch().isEmpty else { return .stale }
        switch await store.installRenewal(owner, ready, engineEpoch: epoch) {
        case .unverified: return .storageFailure
        case .superseded: return .stale
        case .confirmed:
            // Installation creates a new account owner. Store verifies the exact ready record and installed replacement.
            guard let installed = store.renewalOwner(owner.provider) else { return .stale }
            return await finish(ready, owner: installed, store: store, epoch: epoch)
        }
    }

    private static func finish(_ note: KeyRenewal, owner: KeyRenewal.Owner, store: Store,
                               epoch: @MainActor () -> [Int]) async -> Result {
        guard !epoch().isEmpty else { return .stale }
        return await store.renewal(owner, .finish(note), engineEpoch: epoch) == .missing ? .installed : .storageFailure
    }
}
