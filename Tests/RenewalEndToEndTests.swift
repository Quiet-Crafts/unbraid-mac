import CryptoKit
import Synchronization
import XCTest

@MainActor
final class RenewalEndToEndTests: XCTestCase {
    private static let day: Int64 = 86_400_000

    func testScheduledProvidersIncludeViaAndExcludeUnusedAndImported() {
        let entry = Route(id: "entry", loc: Location(provider: "airvpn"))
        let exit = Route(id: "exit", loc: Location(provider: "mullvad"), via: entry.id)
        let nativeEntry = Route(id: "native-entry", loc: Location(provider: "ivpn", countryCode: "CH"))
        let nativeExit = Route(id: "native-exit", loc: Location(provider: "ivpn", countryCode: "DE"),
                               via: nativeEntry.id, viaNative: true)
        let imported = Route(id: "imported", loc: Location(provider: "proton"), tsExit: "test-node")
        let unused = Route(id: "unused", loc: Location(provider: "pia"))
        var setup = Setup(routes: [entry, exit, nativeEntry, nativeExit, imported, unused], defaultRoute: exit.id)
        setup.apps = ["test.native": nativeExit.id, "test.imported": imported.id]

        XCTAssertEqual(RenewalRun.usedProviders(in: setup), ["airvpn", "mullvad", "ivpn"])
        setup.routes[1].via = "missing"
        XCTAssertEqual(RenewalRun.usedProviders(in: setup), ["mullvad", "ivpn"])
    }

    func testScheduledConnectDispatchesAnIvpnAccountOnlyWhenDue() async throws {
        let f = try Fixture(.ivpn)
        let http = RenewalHTTPFake([f.ivpnStep()])
        let due = f.start + 7 * Self.day

        await f.runScheduled(.connect, http, at: due - 1, expect: .notDue)
        XCTAssertEqual(http.remaining, 1)
        XCTAssertEqual(f.keyGenerations, 0)
        XCTAssertTrue(try f.note() == nil, "An early connect must leave no renewal receipt")
        await f.runScheduled(.connect, http, at: due, expect: .installed)
        XCTAssertEqual(http.remaining, 0)
        XCTAssertEqual(f.keyGenerations, 1)
        XCTAssertEqual(try f.ivpnAccount().keyAt, due)
        XCTAssertTrue(try f.installedKey() == f.next.privateKey)
    }

    func testScheduledHealthRoundFinishesTheSamePendingRequest() async throws {
        let f = try Fixture(.ivpn)
        let http = RenewalHTTPFake([f.ivpnStep(lostReply: true), f.ivpnStep()])
        let due = f.start + 7 * Self.day

        await f.runScheduled(.healthCheck, http, at: due, expect: .notDue)
        XCTAssertEqual(http.remaining, 2)
        XCTAssertEqual(f.keyGenerations, 0)
        await f.runScheduled(.connect, http, at: due, expect: .lostReply)
        XCTAssertEqual(try f.note()?.phase, .prepared)
        XCTAssertTrue(try f.installedKey() == f.old.privateKey)
        await f.runScheduled(.healthCheck, http, store: f.reopen(), at: due, expect: .installed)
        XCTAssertEqual(http.remaining, 0)
        XCTAssertTrue(http.identicalPostBodies)
        XCTAssertEqual(f.keyGenerations, 1)
        XCTAssertTrue(try f.installedKey() == f.next.privateKey)
        XCTAssertTrue(try f.note() == nil, "A confirmed replay must clear the renewal receipt")
    }

    func testScheduledRenewalOffSkipsStoreAndDispatchForBothTriggers() async throws {
        let f = try Fixture(.ivpn)
        func readStore() -> Store {
            XCTFail("The scheduled entry read the Store with renewal off")
            return f.store
        }
        XCTAssertFalse(NewKeyMenu.enabled)
        for trigger in [RenewalSchedule.Trigger.connect, .healthCheck] {
            await RenewalRun.runScheduled(trigger, store: readStore()) { _, _ in
                XCTFail("The scheduled entry dispatched with renewal off")
            }
        }
        XCTAssertTrue(try f.note() == nil, "The disabled entry must leave no renewal receipt")
    }

    func testIvpnWeeklyDispatchSavesAndRenewsAtNextDueTime() async throws {
        let f = try Fixture(.ivpn)
        let first = f.ivpnStep {
            let note = try XCTUnwrap(f.note())
            let candidate = try JSONDecoder().decode(Ivpn.Pending.self, from: note.payload)
            XCTAssertEqual(note.phase, .prepared)
            XCTAssertTrue(candidate.publicKey == f.next.publicKey)
            XCTAssertTrue(try f.ivpnAccount().privateKey == f.old.privateKey)
        }
        let nextKey = WgKeys.generate()
        let http = RenewalHTTPFake([first, f.ivpnStep(publicKey: nextKey.publicKey)])
        let week = 7 * Self.day

        XCTAssertFalse(NewKeyMenu.enabled)
        await f.run(http, at: f.start + week, feature: .configured, expect: .disabled)
        await f.run(http, at: f.start + week - 1, expect: .notDue)
        await f.run(http, at: f.start + week, trigger: .healthCheck, expect: .notDue)
        XCTAssertEqual(http.remaining, 2)
        XCTAssertTrue(try f.note() == nil, "The renewal receipt should be absent")

        await f.run(http, at: f.start + week, expect: .installed)
        let firstAccount = try f.ivpnAccount()
        XCTAssertTrue(firstAccount.privateKey == f.next.privateKey)
        XCTAssertTrue(firstAccount.psk == FakeKyber.psk)
        XCTAssertEqual(firstAccount.ipAddress, "10.0.0.3")
        XCTAssertEqual(firstAccount.keyAt, f.start + week)
        XCTAssertTrue(try f.note() == nil, "The renewal receipt should be absent")

        let reopened = f.reopen()
        await f.run(http, store: reopened, at: f.start + 2 * week - 1, expect: .notDue)
        XCTAssertEqual(http.remaining, 1)
        await f.run(http, store: reopened, at: f.start + 2 * week, candidate: nextKey, expect: .installed)
        XCTAssertTrue(try f.ivpnAccount().privateKey == nextKey.privateKey)
        XCTAssertEqual(try f.ivpnAccount().keyAt, f.start + 2 * week)
        XCTAssertTrue(try f.note() == nil, "The renewal receipt should be absent")
        XCTAssertEqual(f.keyGenerations, 2)
        XCTAssertEqual(http.remaining, 0)
    }

    func testIvpnLostReplyReplaysIdenticalRequestOnHealthAfterReopen() async throws {
        let f = try Fixture(.ivpn)
        let http = RenewalHTTPFake([f.ivpnStep(lostReply: true), f.ivpnStep()])
        let due = f.start + 7 * Self.day
        await f.run(http, at: due, expect: .lostReply)
        XCTAssertEqual(try f.note()?.phase, .prepared)
        XCTAssertTrue(try f.ivpnAccount().privateKey == f.old.privateKey)

        let reopened = f.reopen()
        await f.run(http, store: reopened, at: due, trigger: .healthCheck, expect: .installed)
        XCTAssertEqual(f.keyGenerations, 1)
        XCTAssertTrue(http.identicalPostBodies)
        XCTAssertEqual(http.remaining, 0)
        XCTAssertTrue(try f.ivpnAccount().privateKey == f.next.privateKey)
        XCTAssertTrue(try f.note() == nil, "The renewal receipt should be absent")
    }

    func testIvpnRefusedHealthReplayKeepsTheCandidateForConnect() async throws {
        let f = try Fixture(.ivpn)
        let http = RenewalHTTPFake([
            f.ivpnStep(reply: #"{"status":200,"ip_address":"172.16.9.9","kem_cipher1":"short"}"#),
            f.ivpnStep(reply: #"{"status":422,"message":"the request was refused"}"#),
            f.ivpnStep()
        ])
        let due = f.start + 7 * Self.day
        await f.run(http, at: due, expect: .unusableSuccess)
        let reopened = f.reopen()
        await f.run(http, store: reopened, at: due + 60_000, trigger: .healthCheck, expect: .refused)
        XCTAssertEqual(try f.note()?.phase, .observed)
        XCTAssertTrue(http.identicalPostBodies)
        await f.run(http, store: reopened, at: due + 120_000, trigger: .healthCheck, expect: .notDue)
        XCTAssertEqual(http.remaining, 1)
        await f.run(http, store: reopened, at: due + 120_000, expect: .installed)
        XCTAssertEqual(f.keyGenerations, 1)
        XCTAssertEqual(http.remaining, 0)
    }

    func testInterruptedPendingWriteDoesNotSendRenewal() async throws {
        for provider in [KeyRenewal.Provider.ivpn, .airvpn] {
            let f = try Fixture(provider, interval: .oneDay)
            let http = RenewalHTTPFake(provider == .ivpn ? [] : [f.airList()])
            f.fault.arm(file: provider.file)
            await f.run(http, at: f.start + Self.day, expect: .storageFailure)
            XCTAssertTrue(f.fault.didInterrupt)
            XCTAssertTrue(try f.note() == nil, "An interrupted preparation must not create a receipt")
            XCTAssertTrue(try f.installedKey() == f.old.privateKey)
            XCTAssertEqual(http.remaining, 0)
        }
    }

    func testIvpnInterruptedAccountWriteRecoversReadyReceiptWithoutSendingAgain() async throws {
        let f = try Fixture(.ivpn)
        let http = RenewalHTTPFake([f.ivpnStep()])
        let due = f.start + 7 * Self.day
        let predecessor = try XCTUnwrap(f.vault.openSnapshot("accounts.bin")).ciphertext
        f.fault.arm()
        await f.run(http, at: due, expect: .storageFailure)
        XCTAssertTrue(f.fault.didInterrupt)
        XCTAssertTrue(try f.vault.openSnapshot("accounts.bin")?.ciphertext == predecessor)
        let ready = try XCTUnwrap(f.note())
        XCTAssertEqual(ready.phase, .ready)
        let replacement = try Ivpn.account(XCTUnwrap(ready.replacement))
        XCTAssertTrue(replacement.privateKey == f.next.privateKey)

        await f.run(http, store: f.reopen(), at: due, trigger: .healthCheck, expect: .installed)
        XCTAssertTrue(try f.ivpnAccount().privateKey == f.next.privateKey)
        XCTAssertTrue(try f.note() == nil, "The renewal receipt should be absent")
        XCTAssertEqual(f.keyGenerations, 1)
        XCTAssertEqual(http.remaining, 0)
    }

    func testAirVpnUsesSavedIntervalAndWaitsForVerifiedGenerator() async throws {
        let f = try Fixture(.airvpn)
        let http = RenewalHTTPFake([
            f.airList(),
            f.airRenew {
                XCTAssertEqual(try f.note()?.phase, .requested)
                XCTAssertTrue(try f.airAccount().credentials.privateKey == f.old.privateKey)
            },
            f.airList(creating: true), f.airList(replacement: true), f.airStatus(),
            f.airGenerator(replacement: false) {
                XCTAssertEqual(try f.note()?.phase, .observed)
                XCTAssertTrue(try f.airAccount().credentials.privateKey == f.old.privateKey)
            },
            f.airList(replacement: true), f.airStatus(), f.airGenerator()
        ])
        await f.run(http, at: f.start + 30 * Self.day, expect: .notDue)
        XCTAssertEqual(http.remaining, 9)
        NewKeyMenu.selection(for: "airvpn", in: f.store).wrappedValue = .threeDays
        await FileWork.shared.drain()
        let reopened = f.reopen()
        XCTAssertEqual(reopened.setup.opts["airvpn"]?["rotate"], "3")
        let due = f.start + 3 * Self.day
        await f.run(http, store: reopened, at: due - 1, expect: .notDue)
        XCTAssertEqual(http.remaining, 9)
        await f.run(http, store: reopened, at: due, expect: .installed)
        let account = try f.airAccount()
        XCTAssertTrue(account.credentials.privateKey == f.next.privateKey)
        XCTAssertTrue(account.credentials.deviceKey == f.next.publicKey)
        XCTAssertEqual(account.credentials.deviceId, Fixture.deviceID)
        XCTAssertTrue(account.credentials.ownDevice == true)
        XCTAssertEqual(account.credentials.address, [Fixture.nextIP + "/32"])
        XCTAssertEqual(account.keyAt, due)
        XCTAssertEqual(f.pauseCount.value.withLock { $0 }, 2)
        XCTAssertTrue(try f.note() == nil, "The renewal receipt should be absent")
        XCTAssertEqual(http.remaining, 0)
    }

    func testAirVpnRefusalKeepsReceiptUntilOldKeyIsConfirmed() async throws {
        let f = try Fixture(.airvpn, interval: .oneDay)
        let http = RenewalHTTPFake([f.airList(), f.airRenew(refused: true), f.airList(), f.airList()])
        let due = f.start + Self.day
        await f.run(http, at: due, expect: .refused)
        XCTAssertEqual(try f.note()?.phase, .requested)
        let reopened = f.reopen()
        await f.run(http, store: reopened, at: due + 60_000, trigger: .healthCheck, expect: .lostReply)
        XCTAssertEqual(try f.note()?.phase, .requested)
        XCTAssertEqual(http.remaining, 1)
        await f.run(http, store: reopened, at: due + 2 * 3_600_000, trigger: .healthCheck, expect: .refused)
        XCTAssertNil(try f.note())
        XCTAssertTrue(try f.airAccount().credentials.privateKey == f.old.privateKey)
        XCTAssertEqual(f.pauseCount.value.withLock { $0 }, 0)
        XCTAssertEqual(http.remaining, 0)
    }

    func testAirVpnLostReplyPollsWithoutRenewingAgain() async throws {
        let f = try Fixture(.airvpn, interval: .oneDay)
        let http = RenewalHTTPFake([
            f.airList(), f.airRenew(lostReply: true),
            f.airList(replacement: true), f.airStatus(), f.airGenerator()
        ])
        let due = f.start + Self.day
        await f.run(http, at: due, expect: .lostReply)
        XCTAssertEqual(try f.note()?.phase, .requested)
        XCTAssertTrue(try f.airAccount().credentials.privateKey == f.old.privateKey)
        XCTAssertEqual(http.remaining, 3)

        await f.run(http, store: f.reopen(), at: due, trigger: .healthCheck, expect: .installed)
        XCTAssertTrue(try f.airAccount().credentials.privateKey == f.next.privateKey)
        XCTAssertTrue(try f.note() == nil, "The renewal receipt should be absent")
        XCTAssertEqual(http.remaining, 0)
    }

    func testSignOutDuringProviderReplyPreventsLateInstall() async throws {
        for provider in [KeyRenewal.Provider.ivpn, .airvpn] {
            let f = try Fixture(provider, interval: .oneDay)
            let due = f.start + Self.day
            let http = RenewalHTTPFake(provider == .ivpn ? [f.ivpnStep(), f.ivpnSignOut()] : [f.airList(), f.airRenew()])
            let outgoing = try XCTUnwrap(f.store.accounts[provider.rawValue])
            await f.run(http, at: due, beforeReply: {
                f.store.beginAccountSignOut(provider.rawValue)
                switch provider {
                case .ivpn:
                    var ivpn = Ivpn()
                    ivpn.deleteSession = { token in
                        try await http.send(RenewalRun.ivpnHTTPRequest(path: "/v4/session/delete",
                                                                       body: Data(JSON.encode(["session_token": token]).utf8)))
                    }
                    let released = await ivpn.signOut(outgoing)
                    XCTAssertTrue(released)
                case .airvpn:
                    // The same fake rejects any unexpected device delete or list.
                    let removed = await f.airProvider(http).signOut(outgoing)
                    XCTAssertFalse(removed)
                }
                let saved = await withCheckedContinuation { done in
                    f.store.account(provider.rawValue, nil) { done.resume(returning: $0) }
                }
                XCTAssertTrue(saved)
            }, expect: .stale)
            XCTAssertTrue(f.reopen().accounts[provider.rawValue] == nil, "Late reply restored the signed-out account")
            XCTAssertEqual(try f.note()?.phase, provider == .ivpn ? nil : .requested)
            XCTAssertEqual(http.remaining, 0)
            await f.run(http, store: f.reopen(), at: due, expect: .notDue)
        }
    }

    func testRenewedAccountReplacesOldSealedTunnelOnlyAfterConfirmation() async throws {
        for provider in [KeyRenewal.Provider.ivpn, .airvpn] {
            let f = try Fixture(provider, interval: .oneDay)
            let tunnel = try RenewalTestTunnel(vault: f.vault, setup: f.store.setupStamp)
            let old = try tunnel.sealedConfig(privateKey: f.old.privateKey)
            let first = try tunnel.withdraw(generation: 1)
            try tunnel.activate(first, bytes: old)
            let outgoingAttempt = try tunnel.attempt()
            XCTAssertEqual(tunnel.consume(outgoingAttempt, bytes: old), .consumed)

            let outgoingStage = try tunnel.stage(old)
            let renewal = try tunnel.withdraw(generation: 2)
            XCTAssertTrue(tunnel.staging.take(outgoingStage) == nil, "The old stage survived withdrawal")
            XCTAssertEqual(tunnel.consume(outgoingAttempt, bytes: old), .refused)
            let verifyWithdrawal: @MainActor () throws -> Void = {
                XCTAssertEqual(tunnel.consume(outgoingAttempt, bytes: old), .refused)
                XCTAssertTrue(try f.installedKey() == f.old.privateKey)
            }
            let http = RenewalHTTPFake(provider == .ivpn
                ? [f.ivpnStep(before: verifyWithdrawal)]
                : [f.airList(), f.airRenew(before: verifyWithdrawal), f.airList(replacement: true),
                   f.airStatus(), f.airGenerator()])
            await f.run(http, at: f.start + Self.day, admitted: { tunnel.isWithdrawn(renewal) }, expect: .installed)
            let saved = try f.installedKey()
            XCTAssertTrue(saved == f.next.privateKey)
            tunnel.noteSetup(f.reopen().setupStamp)
            let replacement = try tunnel.sealedConfig(privateKey: saved)
            try tunnel.confirmInterruptedActivation(renewal, bytes: replacement, outgoing: outgoingAttempt, old: old)
            XCTAssertEqual(http.remaining, 0)
        }
    }

    private nonisolated struct FakeKyber: Ivpn.Kyber {
        static let psk = Data(repeating: 3, count: 32).base64EncodedString()
        func keyPair() throws -> (public: String, private: String) { ("fake-kem-public", "fake-kem-private") }
        func psk(private key: String, cipher: String) throws -> String {
            guard key == "fake-kem-private", cipher == "fake-cipher" else { throw Fail("Unexpected fake KEM input") }
            return Self.psk
        }
    }

    @MainActor
    private final class Fixture {
        static let deviceID = "fake-owned-id"
        static let deviceName = "fake-owned"
        static let nextIP = "10.12.0.3"
        static let apiKey = String(repeating: "a", count: 64)
        static let session = "fake-session"
        let provider: KeyRenewal.Provider
        let start = RenewalEndToEndTests.day
        let old = WgKeys.generate()
        let next = WgKeys.generate()
        let dir = FileManager.default.temporaryDirectory.appending(path: "renewal-e2e-\(UUID())")
        let suite = "RenewalEndToEndTests.\(UUID())"
        let defaults: UserDefaults
        let vault: Sealed
        let store: Store
        let journal: AirCleanup
        let fault = RenewalAccountWriteFault()
        /// A reference, so the provider's pause closure can share the count (a Mutex can't be captured by copy).
        final class Count: Sendable { let value = Mutex(0) }
        let pauseCount = Count()
        var keyGenerations = 0

        init(_ provider: KeyRenewal.Provider, interval: RenewalSchedule? = nil) throws {
            self.provider = provider
            defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
            defaults.set(UUID().uuidString, forKey: "setupStamp")
            let key = SymmetricKey(size: .bits256)
            vault = Sealed(dir: dir, beforeRename: { [fault, dir] in fault.interrupt(name: $0, in: dir) }, key: { key })
            journal = AirCleanup(vault: vault)
            let account: String
            switch provider {
            case .ivpn:
                account = JSON.encode(Ivpn.Account(accountId: "fake-account", sessionToken: Self.session,
                    privateKey: old.privateKey, ipAddress: "10.0.0.2", psk: ProviderFixtures.psk, keyAt: start))
            case .airvpn:
                let air = AirVpn()
                var credentials = try air.keyAccount(air.parseKey(["key": Self.config(old.privateKey, ip: "10.12.0.2")]))
                credentials.apiKey = Self.apiKey
                credentials.device = Self.deviceName
                credentials.deviceId = Self.deviceID
                credentials.deviceKey = old.publicKey
                credentials.ownDevice = true
                account = JSON.encode(AirVpn.RenewalAccount(credentials, keyAt: start))
            }
            let route = Route(id: "fake-route", loc: Location(provider: provider.rawValue))
            var setup = Setup(routes: [route], defaultRoute: route.id)
            setup.profileSalt = UUID().uuidString
            if let interval { setup.setRenewalInterval(interval, for: provider.rawValue) }
            let encoder = JSONEncoder()
            encoder.userInfo[Setup.includeProfileSalt] = true
            XCTAssertTrue(vault.write("setup.bin", try encoder.encode(setup)))
            XCTAssertTrue(vault.write("accounts.bin", try encoder.encode([provider.rawValue: account])))
            store = Store(dir: dir, vault: vault, defaults: defaults)
        }

        deinit {
            UserDefaults(suiteName: suite)?.removePersistentDomain(forName: suite)
            try? FileManager.default.removeItem(at: dir)
        }

        func reopen() -> Store { Store(dir: dir, vault: vault, defaults: defaults) }

        func note() throws -> KeyRenewal? {
            guard let data = try vault.open(provider.file) else { return nil }
            return try JSONDecoder().decode(KeyRenewal.self, from: data)
        }

        func ivpnAccount() throws -> Ivpn.Account { try Ivpn.account(XCTUnwrap(reopen().accounts["ivpn"])) }

        func airAccount() throws -> AirVpn.RenewalAccount {
            let blob = try XCTUnwrap(reopen().accounts["airvpn"])
            return try JSONDecoder().decode(AirVpn.RenewalAccount.self, from: Data(blob.utf8))
        }

        func installedKey() throws -> String {
            switch provider {
            case .ivpn: try ivpnAccount().privateKey
            case .airvpn: try airAccount().credentials.privateKey
            }
        }

        func runScheduled(_ trigger: RenewalSchedule.Trigger, _ http: RenewalHTTPFake, store: Store? = nil,
                          at now: Int64, expect: RenewalRun.Result, file: StaticString = #filePath, line: UInt = #line) async {
            let saved = store ?? self.store
            var calls: [KeyRenewal.Provider] = []
            await RenewalRun.runScheduled(trigger, store: saved, feature: .enabledForTesting) { provider, reason in
                calls.append(provider)
                XCTAssertEqual(reason, trigger, file: file, line: line)
                guard provider == self.provider else { return }
                await self.run(http, store: saved, at: now, trigger: reason, expect: expect, file: file, line: line)
            }
            XCTAssertEqual(calls, [provider], file: file, line: line)
        }

        func run(_ http: RenewalHTTPFake, store: Store? = nil, at now: Int64,
                 trigger: RenewalSchedule.Trigger = .connect, candidate: WgKeys.Keys? = nil,
                 feature: RenewalRun.Feature = .enabledForTesting, beforeReply: (@MainActor @Sendable () async -> Void)? = nil,
                 admitted: (() -> Bool)? = nil,
                 expect: RenewalRun.Result, file: StaticString = #filePath, line: UInt = #line) async {
            let entry = KeyRenewal.Admission(epoch: [1], phase: .off, testing: false, busy: false, erasing: false)!
            let outcome = await RenewalRun.dispatch(provider, store: store ?? self.store, trigger: trigger,
                admission: { admitted?() == false ? .unavailable : .entered(entry) }, clock: { now }, airvpn: airProvider(http, beforeReply: beforeReply),
                kyber: FakeKyber(), keys: {
                    self.keyGenerations += 1
                    let key = candidate ?? self.next
                    return Ivpn.Pending(privateKey: key.privateKey, publicKey: key.publicKey,
                                        kemPublic: "fake-kem-public", kemPrivate: "fake-kem-private")
                }, sendIvpn: { request in
                    await RenewalRun.sendIvpnRequest(request) { outgoing in
                        let reply = try await http.send(outgoing)
                        await beforeReply?()
                        return reply
                    }
                }, feature: feature)
            XCTAssertEqual(outcome, expect, file: file, line: line)
        }

        func airProvider(_ http: RenewalHTTPFake, beforeReply: (@MainActor @Sendable () async -> Void)? = nil) -> AirVpn {
            var air = AirVpn()
            air.journal = journal
            air.api = AirVpn.apiTransport { request in
                let body = try await http.get(request)
                if request.url?.query()?.hasPrefix("action=renew&") == true { await beforeReply?() }
                return body
            }
            air.status = { try await http.get(AirVpn.apiRequest("status")) }
            air.pause = { [pauseCount] in pauseCount.value.withLock { $0 += 1 } }
            return air
        }

        func ivpnStep(publicKey: String? = nil, lostReply: Bool = false,
                      reply: String = #"{"status":200,"ip_address":"10.0.0.3/24","kem_cipher1":"fake-cipher"}"#,
                      before: (@MainActor () throws -> Void)? = nil) -> RenewalHTTPFake.Step {
            .init("POST", "https://api.ivpn.net/v4/session/wg/set", headers: [
                "Content-Type": "application/json", "Accept": "application/json"
            ], body: ["session_token": Self.session, "public_key": publicKey ?? next.publicKey,
                      "connected_public_key": "", "kem_public_key1": "fake-kem-public", "kem_library_version": "0.10.0"],
            reply: reply,
            lostReply: lostReply, before: before)
        }

        func ivpnSignOut() -> RenewalHTTPFake.Step {
            .init("POST", "https://api.ivpn.net/v4/session/delete",
                  headers: ["Content-Type": "application/json", "Accept": "application/json"],
                  body: ["session_token": Self.session], reply: #"{"status":200}"#)
        }

        func airList(replacement: Bool = false, creating: Bool = false) -> RenewalHTTPFake.Step {
            let other = ["id": "fake-unrelated", "name": Self.deviceName, "status": "ready", "wireguard_public_key": old.publicKey,
                         "wireguard_ipv4": "10.12.0.9"]
            let own: [String: Any] = [
                "id": Self.deviceID, "name": Self.deviceName, "status": creating ? "create" : "ready",
                "wireguard_public_key": creating ? NSNull() as Any : (replacement ? next.publicKey : old.publicKey),
                "wireguard_ipv4": replacement ? Self.nextIP : "10.12.0.2"
            ]
            let payload: [String: Any] = ["action": "list", "devices": [other, own], "result": "ok"]
            let reply = try! JSONSerialization.data(withJSONObject: payload)
            return .init("GET", "https://airvpn.org/api/devices/", headers: ["API-KEY": Self.apiKey],
                         reply: String(decoding: reply, as: UTF8.self))
        }

        func airRenew(lostReply: Bool = false, refused: Bool = false, before: (@MainActor () throws -> Void)? = nil) -> RenewalHTTPFake.Step {
            .init("GET", "https://airvpn.org/api/devices/?action=renew&id=fake-owned-id", headers: ["API-KEY": Self.apiKey],
                  reply: refused ? #"{"error":"Not allowed"}"# : #"{"action":"renew","result":"ok"}"#,
                  lostReply: lostReply, before: before)
        }

        func airStatus() -> RenewalHTTPFake.Step {
            .init("GET", "https://airvpn.org/api/status/",
                  reply: #"{"servers":[{"public_name":"Fake","country_name":"Test","country_code":"NL","ip_v4_in1":"192.0.2.20","health":"ok","currentload":1}]}"#)
        }

        func airGenerator(replacement: Bool = true, before: (@MainActor () throws -> Void)? = nil) -> RenewalHTTPFake.Step {
            .init("GET", "https://airvpn.org/api/generator/?device=fake-owned&iplayer_entry=ipv4&iplayer_exit=ipv4&protocols=wireguard_1_udp_1637&resolve=on&servers=Fake&system=linux",
                  headers: ["API-KEY": Self.apiKey],
                  reply: replacement ? Self.config(next.privateKey, ip: Self.nextIP) : Self.config(old.privateKey, ip: "10.12.0.2"),
                  before: before)
        }

        private static func config(_ privateKey: String, ip: String) -> String {
            ProviderFixtures.conf(ip + "/32", endpoint: "192.0.2.20:1637", preshared: true)
                .replacingOccurrences(of: ProviderFixtures.priv, with: privateKey)
        }
    }
}
