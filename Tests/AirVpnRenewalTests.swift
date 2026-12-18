import CryptoKit
import Synchronization
import XCTest

@MainActor
final class AirVpnRenewalTests: XCTestCase {
    nonisolated private static let now: Int64 = 10 * 86_400_000
    nonisolated private static let ownID = "fake-own-id"
    nonisolated private static let apiKey = String(repeating: "a", count: 64)
    nonisolated private static let oldKey = WgKeys.generate()
    nonisolated private static let newKey = WgKeys.generate()
    nonisolated private static let oldIP = "192.0.2.10"
    nonisolated private static let newIP = "192.0.2.11"

    func testRenewRequestCodecAndAmbiguousReplies() {
        let request = AirVpn.RenewalRequest(deviceID: Self.ownID)
        XCTAssertEqual(request.query, ["action": "renew", "id": Self.ownID])
        for (body, expected) in [
            (#"{"action":"renew","result":"ok"}"#, AirVpn.RenewalReply.queued),
            (#"{"action":"renew","result":"ok","id":"fake-other-id"}"#, .lostReply),
            (#"{"action":"delete","result":"ok"}"#, .lostReply),
            (#"{"action":"renew","result":"unexpected"}"#, .lostReply),
            (#"{"error":"Not allowed"}"#, .refused),
            (#"{"error":"Not authorized"}"#, .accountProblem),
            (#"{"error":42,"action":"renew","result":"ok"}"#, .lostReply),
            (#"{}"#, .lostReply), ("fake text", .lostReply)
        ] {
            XCTAssertEqual(AirVpn.renewalReply(Data(body.utf8), request: request), expected)
        }
    }

    func testBorrowedManualImportedPendingHealthAndNeverMakeNoCalls() async throws {
        for fixture in [
            try Fixture(owned: false), try Fixture(manual: true), try Fixture(importedPending: true)
        ] {
            let fake = Fake()
            await fixture.run(fake, expect: .notDue)
            XCTAssertTrue(fake.calls.isEmpty)
            XCTAssertNil(try fixture.note())
        }
        let fixture = try Fixture()
        let fake = Fake()
        XCTAssertEqual(RenewalSchedule.initial(for: "airvpn"), .never)
        await fixture.run(fake, schedule: .never, expect: .notDue)
        await fixture.run(fake, trigger: .healthCheck, expect: .notDue)
        XCTAssertTrue(fake.calls.isEmpty)
        XCTAssertNil(try fixture.note())
    }

    func testMissingDeletedAndChangedDeviceNeverSendRenewal() async throws {
        let other = Self.row(id: "fake-other-id")
        for (rows, expected) in [
            ([other], RenewalRun.Result.accountProblem),
            ([Self.row(status: "deleted"), other], .accountProblem),
            ([Self.row(key: Self.newKey.publicKey, ip: Self.newIP), other], .stale)
        ] {
            let fixture = try Fixture()
            let fake = Fake(lists: [Self.list(rows)])
            await fixture.run(fake, expect: expected)
            XCTAssertEqual(fake.calls, ["list"])
            XCTAssertNil(try fixture.note())
        }
    }

    func testStaleListNeverSettlesAtOneHourAndOriginalKeyCanExpireAfterward() async throws {
        let fixture = try Fixture()
        let original = try fixture.accountBlob()
        let start = Fake(lists: [Self.list([Self.row()])])
        start.renew = #"{"error":"Not allowed"}"#
        await fixture.run(start, expect: .refused)
        XCTAssertEqual(start.calls, ["list", "renew"])
        let receipt = try XCTUnwrap(fixture.note())

        let staleList = Fake(lists: Array(repeating: Self.list([Self.row()]), count: 11))
        await fixture.run(staleList, store: fixture.reopen(), now: Self.now + 3_600_000, schedule: .never, expect: .lostReply)
        XCTAssertEqual(staleList.calls, Array(repeating: "list", count: 11))
        XCTAssertEqual(staleList.pauses, 10)
        XCTAssertEqual(try fixture.note(), receipt)
        XCTAssertEqual(try fixture.accountBlob(), original)

        let later = Fake(lists: [Self.list([Self.row()])])
        await fixture.run(later, store: fixture.reopen(), now: Self.now + 3_600_001, schedule: .never, expect: .refused)
        XCTAssertEqual(later.calls, ["list"])
        XCTAssertNil(try fixture.note())
        XCTAssertEqual(try fixture.accountBlob(), original)
    }

    func testInvalidListedKeysAndUnverifiedConfigsKeepOriginalAccount() async throws {
        let zeros = Data(repeating: 0, count: 32).base64EncodedString()
        for key in ["fake-invalid-key", zeros] {
            let fixture = try Fixture()
            let invalid = Self.list([Self.row(key: key)])
            let fake = Fake(lists: [Self.list([Self.row()])] + Array(repeating: invalid, count: 11))
            let original = try fixture.accountBlob()
            await fixture.run(fake, expect: .lostReply)
            XCTAssertFalse(fake.calls.contains("generator"))
            XCTAssertEqual(try fixture.note()?.phase, .requested)
            XCTAssertEqual(try fixture.accountBlob(), original)
        }

        for config in [Self.config(Self.newKey.privateKey, Self.oldIP), Self.config(WgKeys.generate().privateKey, Self.newIP)] {
            let fixture = try Fixture()
            let original = try fixture.accountBlob()
            let fake = Fake(lists: [Self.list([Self.row()]), Self.replacementList], configs: [config])
            await fixture.run(fake, expect: .unusableSuccess)
            XCTAssertEqual(fake.calls, ["list", "renew", "list", "generator"])
            XCTAssertEqual(fake.pauses, 0)
            let observed = try XCTUnwrap(fixture.note())
            XCTAssertEqual(observed.phase, .observed)
            let evidence = try JSONSerialization.jsonObject(with: observed.payload) as? [String: Any]
            XCTAssertEqual(evidence?["observedKey"] as? String, Self.newKey.publicKey)
            XCTAssertEqual(try fixture.accountBlob(), original)
        }
    }

    func testRestartMidPollUsesSameIDAndBlocksCleanupUntilVerified() async throws {
        let fixture = try Fixture()
        let cleanup = AirCleanup.Record(key: Self.apiKey, id: Self.ownID)
        try await fixture.journal.add(cleanup)
        await fixture.journal.release(cleanup)
        let fake = Fake(lists: [Self.list([Self.row()]), Self.list([Self.row(status: "create", key: "")])])
        fake.beforeRenew = { [weak fake] in
            await fixture.provider(try XCTUnwrap(fake)).retryCleanup()
            let note = try fixture.note()
            XCTAssertEqual(note?.phase, .requested)
            XCTAssertEqual(try fixture.account().privateKey, Self.oldKey.privateKey)
        }
        fake.interruptPause = true
        await fixture.run(fake, expect: .lostReply)
        XCTAssertEqual(fake.calls, ["list", "renew", "list"])
        let receipt = try XCTUnwrap(fixture.note())

        let resumed = Fake(lists: [Self.replacementList], configs: [Self.config(Self.newKey.privateKey, Self.newIP)])
        resumed.beforeGenerator = { [weak resumed] in
            let note = try fixture.note()
            XCTAssertEqual(note?.id, receipt.id)
            XCTAssertEqual(note?.phase, .observed)
            XCTAssertEqual(try fixture.account().privateKey, Self.oldKey.privateKey)
            await fixture.provider(try XCTUnwrap(resumed)).retryCleanup()
        }
        await fixture.run(resumed, store: fixture.reopen(), schedule: .never, expect: .installed)
        XCTAssertEqual(resumed.calls, ["list", "generator"])
        let installed = try fixture.account()
        XCTAssertEqual(installed.deviceId, Self.ownID)
        XCTAssertEqual(installed.device, "fake-renamed")
        XCTAssertEqual(installed.deviceKey, Self.newKey.publicKey)
        XCTAssertEqual(installed.privateKey, Self.newKey.privateKey)
        XCTAssertEqual(installed.address, [Self.newIP + "/32"])
        XCTAssertNil(try fixture.note())

        let nextConnect = Fake()
        await fixture.run(nextConnect, store: fixture.reopen(), expect: .notDue)
        XCTAssertTrue(nextConnect.calls.isEmpty)
    }

    func testStaleGeneratorGetsOneRetryWithinPollBudget() async throws {
        for stillStale in [false, true] {
            let fixture = try Fixture()
            let old = Self.config(Self.oldKey.privateKey, Self.oldIP)
            let good = Self.config(Self.newKey.privateKey, Self.newIP)
            let fake = Fake(lists: [Self.list([Self.row()]), Self.replacementList, Self.replacementList],
                            configs: [old, stillStale ? old : good])
            await fixture.run(fake, expect: stillStale ? .unusableSuccess : .installed)
            XCTAssertEqual(fake.calls, ["list", "renew", "list", "generator", "list", "generator"])
            XCTAssertEqual(fake.pauses, 1)
        }

        let fixture = try Fixture()
        let waiting = Self.list([Self.row(status: "create", key: "")])
        let fake = Fake(lists: [Self.list([Self.row()])] + Array(repeating: waiting, count: 10) + [Self.replacementList],
                        configs: [Self.config(Self.oldKey.privateKey, Self.oldIP)])
        await fixture.run(fake, expect: .unusableSuccess)
        XCTAssertEqual(fake.calls.filter { $0 == "list" }.count, 12) // includes preflight
        XCTAssertEqual(fake.calls.filter { $0 == "generator" }.count, 1)
        XCTAssertEqual(fake.pauses, 10)
    }

    func testObservedEvidenceSurvivesStaleListAndLostRenewalReplyIsNeverResent() async throws {
        let fixture = try Fixture()
        let lost = Fake(lists: [Self.list([Self.row()])])
        lost.renew = "fake lost reply"
        await fixture.run(lost, expect: .lostReply)
        XCTAssertEqual(lost.calls, ["list", "renew"])

        let stale = Fake(lists: [Self.replacementList, Self.list([Self.row()])],
                         configs: [Self.config(Self.oldKey.privateKey, Self.newIP)])
        await fixture.run(stale, store: fixture.reopen(), now: Self.now + 3_600_001, expect: .unusableSuccess)
        XCTAssertEqual(stale.calls, ["list", "generator", "list"])
        let observed = try XCTUnwrap(fixture.note())
        XCTAssertEqual(observed.phase, .observed)

        let oldList = Fake(lists: Array(repeating: Self.list([Self.row()]), count: 11))
        await fixture.run(oldList, store: fixture.reopen(), now: Self.now + 7_200_000, expect: .lostReply)
        XCTAssertEqual(try fixture.note(), observed)
        XCTAssertEqual(try fixture.account().privateKey, Self.oldKey.privateKey)
    }

    func testBlankDeviceNameStillRecordsReplacementBeforeStaleListing() async throws {
        let fixture = try Fixture()
        let original = try fixture.accountBlob()
        let unnamed = Self.list([Self.row(name: " \t", key: Self.newKey.publicKey, ip: Self.newIP)])
        let start = Fake(lists: [Self.list([Self.row()]), unnamed])
        await fixture.run(start, expect: .unusableSuccess)
        XCTAssertEqual(start.calls, ["list", "renew", "list"])
        let observed = try XCTUnwrap(fixture.note())
        XCTAssertEqual(observed.phase, .observed)
        XCTAssertEqual(try fixture.accountBlob(), original)

        let stale = Fake(lists: Array(repeating: Self.list([Self.row()]), count: 11))
        await fixture.run(stale, store: fixture.reopen(), now: Self.now + 3_600_001, expect: .lostReply)
        XCTAssertEqual(stale.calls, Array(repeating: "list", count: 11))
        XCTAssertEqual(try fixture.note(), observed)
        XCTAssertEqual(try fixture.accountBlob(), original)

        let named = Fake(lists: [Self.replacementList], configs: [Self.config(Self.newKey.privateKey, Self.newIP)])
        await fixture.run(named, store: fixture.reopen(), now: Self.now + 3_600_002, expect: .installed)
        XCTAssertEqual(named.calls, ["list", "generator"])
        XCTAssertNil(try fixture.note())
    }

    func testRestartRejectsDifferentReplacementKeyAfterObservation() async throws {
        let fixture = try Fixture()
        let original = try fixture.accountBlob()
        let start = Fake(lists: [Self.list([Self.row()]), Self.replacementList],
                         configs: [Self.config(Self.newKey.privateKey, Self.oldIP)])
        await fixture.run(start, expect: .unusableSuccess)
        let observed = try XCTUnwrap(fixture.note())
        XCTAssertEqual(observed.phase, .observed)

        let otherKey = WgKeys.generate()
        let different = Self.list([Self.row(name: "fake-renamed", key: otherKey.publicKey, ip: Self.newIP)])
        let resumed = Fake(lists: Array(repeating: different, count: 11),
                           configs: [Self.config(otherKey.privateKey, Self.newIP)])
        await fixture.run(resumed, store: fixture.reopen(), now: Self.now + 3_600_001, expect: .lostReply)
        XCTAssertEqual(resumed.calls, Array(repeating: "list", count: 11))
        XCTAssertEqual(try fixture.note(), observed)
        XCTAssertEqual(try fixture.accountBlob(), original)
    }

    func testInstallsReplacementPresharedKey() async throws {
        let fixture = try Fixture()
        let newPresharedKey = Data(repeating: 7, count: 32).base64EncodedString()
        XCTAssertTrue(try fixture.account().presharedKey == ProviderFixtures.psk)
        XCTAssertTrue(newPresharedKey != ProviderFixtures.psk)
        let fake = Fake(lists: [Self.list([Self.row()]), Self.replacementList],
                        configs: [Self.config(Self.newKey.privateKey, Self.newIP, presharedKey: newPresharedKey)])
        await fixture.run(fake, expect: .installed)
        XCTAssertEqual(fake.calls, ["list", "renew", "list", "generator"])
        XCTAssertTrue(try fixture.account().presharedKey == newPresharedKey)
    }

    func testSignOutDuringRotationPreservesTheDevice() async throws {
        let fixture = try Fixture(schedule: .oneWeek)
        let original = try fixture.accountBlob()
        let fake = Fake(lists: [Self.list([Self.row()]), Self.replacementList],
                        configs: [Self.config(Self.newKey.privateKey, Self.newIP)])
        let release = Fake(lists: [Self.list([Self.row()])])
        fake.beforeGenerator = {
            fixture.store.beginAccountSignOut("airvpn")
            _ = await fixture.provider(release).signOut(original)
        }

        let result = await RenewalRun.dispatch(.airvpn, store: fixture.store, trigger: .connect,
                                               admission: { .entered(Fixture.entry) }, clock: { Self.now },
                                               airvpn: fixture.provider(fake),
                                               sendIvpn: { _ in
                                                   XCTFail("AirVPN dispatch called IVPN")
                                                   return .noReply
                                               }, feature: .enabledForTesting)
        XCTAssertEqual(result, .stale)
        XCTAssertEqual(fake.calls, ["list", "renew", "list", "generator"])
        XCTAssertTrue(try fixture.accountBlob() == original, "Rotation installed while sign-out was waiting")
        let saved = await withCheckedContinuation { done in
            fixture.store.account("airvpn", nil) { done.resume(returning: $0) }
        }
        XCTAssertTrue(saved)
        XCTAssertTrue(release.calls.isEmpty, "Sign-out contacted AirVPN during rotation")
        XCTAssertNil(fixture.reopen().accounts["airvpn"])
        XCTAssertEqual(try fixture.note()?.phase, .observed)
    }

    func testSignOutWithSavedRotationSkipsProviderRelease() async throws {
        for fullSignOut in [false, true] {
            let fixture = try Fixture()
            let original = try fixture.accountBlob()
            let started = Fake(lists: [Self.list([Self.row()])])
            started.renew = "{}"
            await fixture.run(started, expect: .lostReply)
            XCTAssertEqual(try fixture.note()?.phase, .requested)

            let release = Fake(lists: [Self.list([Self.row()])])
            let restarted = fixture.reopen()
            restarted.beginAccountSignOut("airvpn")
            if fullSignOut {
                let item = AirCleanup.Record(key: Self.apiKey, id: Self.ownID)
                try await fixture.journal.add(item)
                let owed = try await fixture.journal.beginForgetting()
                let forgotten = await restarted.forgetAll()
                XCTAssertTrue(forgotten)
                XCTAssertNil(try fixture.note(), "Full sign-out did not erase the receipt")
                _ = await fixture.provider(release).signOut(original)
                _ = await fixture.provider(release).removeOwed(owed)
                await fixture.journal.resumeWrites()
            } else {
                let saved = await withCheckedContinuation { done in
                    restarted.account("airvpn", nil) { done.resume(returning: $0) }
                }
                XCTAssertTrue(saved)
                _ = await fixture.provider(release).signOut(original)
            }
            XCTAssertTrue(release.calls.isEmpty, "A saved rotation receipt did not protect the device")
        }
    }

    func testSavedRotationAllowsCleanupForAnotherAccountWithTheSameDeviceID() async throws {
        let fixture = try Fixture()
        let started = Fake(lists: [Self.list([Self.row()])])
        started.renew = "{}"
        await fixture.run(started, expect: .lostReply)
        let owned = AirCleanup.Record(key: Self.apiKey, id: Self.ownID)
        let other = AirCleanup.Record(key: String(repeating: "b", count: 64), id: Self.ownID)
        for item in [owned, other] {
            try await fixture.journal.add(item)
            await fixture.journal.release(item)
        }
        var provider = fixture.provider(Fake())
        let response = Self.list([Self.row()])
        let deletes = Mutex(0)
        provider.api = { _, key, query in
            XCTAssertTrue(key == other.key, "Cleanup requested the rotating account")
            guard query["action"] == "delete" else { return response }
            deletes.withLock { $0 += 1 }
            return Data(#"{"error":"unknown device"}"#.utf8)
        }
        await provider.retryCleanup()
        let kept = try await fixture.journal.records()
        XCTAssertEqual(kept.map(\.id), [owned.id])
        XCTAssertTrue(kept == [owned], "The unrelated account was not cleaned up")

        try await fixture.journal.add(other)
        let owed = try await fixture.journal.beginForgetting()
        let forgotten = await fixture.store.forgetAll()
        XCTAssertTrue(forgotten)
        let removed = await provider.removeOwed(owed)
        XCTAssertFalse(removed, "Full sign-out reported that every device was removed")
        XCTAssertEqual(deletes.withLock { $0 }, 2, "Unrelated devices should be removed in both cleanup paths")
        let failed = await fixture.journal.finishReleases([])
        XCTAssertEqual(failed, ["AirVPN"])
    }

    func testCompletedRotationDoesNotBlockSignOutBeforeHoldIsReleased() async throws {
        let fixture = try Fixture()
        let fake = Fake(lists: [Self.list([Self.row()]), Self.replacementList],
                        configs: [Self.config(Self.newKey.privateKey, Self.newIP)])
        await fixture.run(fake, expect: .installed)
        XCTAssertNil(try fixture.note())
        let item = AirCleanup.Record(key: Self.apiKey, id: Self.ownID)
        let hold = await fixture.journal.reserveRenewal(item)
        XCTAssertNotNil(hold)
        let release = Fake(lists: [Self.list([Self.row()])])
        let removed = await fixture.provider(release).signOut(try fixture.accountBlob())
        XCTAssertTrue(removed)
        XCTAssertEqual(release.calls, ["list", "delete"])
    }

    func testFullSignOutReportsProtectedRemoval() async throws {
        let fixture = try Fixture()
        let started = Fake(lists: [Self.list([Self.row()])])
        started.renew = "{}"
        await fixture.run(started, expect: .lostReply)
        let original = try fixture.accountBlob()
        let item = AirCleanup.Record(key: Self.apiKey, id: Self.ownID)
        try await fixture.journal.add(item)
        let owed = try await fixture.journal.beginForgetting()
        let forgotten = await fixture.store.forgetAll()
        XCTAssertTrue(forgotten)
        let release = Fake()
        let signedOut = await fixture.provider(release).signOut(original)
        let removed = await fixture.provider(release).removeOwed(owed)
        XCTAssertFalse(signedOut)
        XCTAssertFalse(removed)
        let failed = await fixture.journal.finishReleases([])
        XCTAssertEqual(failed, ["AirVPN"])
        XCTAssertTrue(release.calls.isEmpty)
    }

    private static func row(id: String = ownID, name: String = "fake-owned", status: String = "ready",
                            key: String = oldKey.publicKey, ip: String = oldIP) -> [String: String] {
        ["id": id, "name": name, "status": status, "wireguard_public_key": key, "wireguard_ipv4": ip]
    }

    private static func list(_ rows: [[String: String]]) -> Data {
        // The unrelated device deliberately appears first, even when it shares the own device's old name.
        try! JSONSerialization.data(withJSONObject: ["devices": rows])
    }

    private static var replacementList: Data {
        list([row(id: "fake-other-id"), row(name: "fake-renamed", key: newKey.publicKey, ip: newIP)])
    }

    private static func config(_ privateKey: String, _ ip: String, presharedKey: String = ProviderFixtures.psk) -> Data {
        Data(ProviderFixtures.conf(ip + "/32", endpoint: "192.0.2.20:1637", preshared: true)
            .replacingOccurrences(of: ProviderFixtures.priv, with: privateKey)
            .replacingOccurrences(of: ProviderFixtures.psk, with: presharedKey).utf8)
    }

    @MainActor
    private final class Fake {
        var calls: [String] = []
        var pauses = 0
        var lists: [Data]
        var configs: [Data]
        var renew = #"{"action":"renew","result":"ok"}"#
        var interruptPause = false
        var beforeRenew: (() async throws -> Void)?
        var beforeGenerator: (() async throws -> Void)?

        init(lists: [Data] = [], configs: [Data] = []) {
            self.lists = lists
            self.configs = configs
        }

        func call(_ service: String, _ key: String, _ query: [String: String]) async throws -> Data {
            XCTAssertEqual(key, AirVpnRenewalTests.apiKey)
            switch (service, query["action"]) {
            case ("devices", nil):
                calls.append("list")
                return try XCTUnwrap(lists.isEmpty ? nil : lists.removeFirst())
            case ("devices", "renew"):
                XCTAssertEqual(query, ["action": "renew", "id": AirVpnRenewalTests.ownID])
                calls.append("renew")
                try await beforeRenew?()
                return Data(renew.utf8)
            case ("devices", "delete"):
                calls.append("delete")
                return Data(#"{"error":"unknown device"}"#.utf8)
            case ("generator", nil):
                XCTAssertEqual(query["device"], "fake-renamed")
                XCTAssertEqual(query["protocols"], "wireguard_1_udp_1637")
                calls.append("generator")
                try await beforeGenerator?()
                return try XCTUnwrap(configs.isEmpty ? nil : configs.removeFirst())
            default:
                calls.append("unexpected")
                XCTFail("Unexpected AirVPN operation")
                throw URLError(.unsupportedURL)
            }
        }

        func pause() throws {
            pauses += 1
            if interruptPause { throw URLError(.networkConnectionLost) }
        }
    }

    @MainActor
    private final class Fixture {
        static let entry = KeyRenewal.Admission(epoch: [1], phase: .off, testing: false, busy: false, erasing: false)!
        let dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appending(path: "build/air-renewal-\(UUID())")
        let suite = "AirVpnRenewalTests.\(UUID())"
        let defaults: UserDefaults
        let vault: Sealed
        let journal: AirCleanup
        let store: Store

        init(owned: Bool = true, manual: Bool = false, importedPending: Bool = false,
             schedule: RenewalSchedule? = nil) throws {
            let key = SymmetricKey(size: .bits256)
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
            defaults.set(UUID().uuidString, forKey: "setupStamp")
            vault = Sealed(dir: dir, key: { key })
            journal = AirCleanup(vault: vault)
            let text = String(decoding: AirVpnRenewalTests.config(AirVpnRenewalTests.oldKey.privateKey, AirVpnRenewalTests.oldIP), as: UTF8.self)
            let provider = AirVpn()
            var account = try provider.keyAccount(provider.parseKey(["key": text]))
            if !manual {
                account.apiKey = AirVpnRenewalTests.apiKey
                account.deviceId = AirVpnRenewalTests.ownID
                account.device = "fake-owned"
                account.deviceKey = AirVpnRenewalTests.oldKey.publicKey
                account.ownDevice = owned
            }
            var json = JSON.encode(account)
            if importedPending { json = String(json.dropLast()) + #","renewing":100}"# }
            XCTAssertTrue(vault.write("accounts.bin", try JSONEncoder().encode(["airvpn": json])))
            let route = Route(id: "fake-route", loc: Location(provider: "airvpn"))
            var setup = Setup(routes: [route], defaultRoute: route.id)
            setup.profileSalt = UUID().uuidString
            if let schedule { setup.setRenewalInterval(schedule, for: "airvpn") }
            let encoder = JSONEncoder()
            encoder.userInfo[Setup.includeProfileSalt] = true
            XCTAssertTrue(vault.write("setup.bin", try encoder.encode(setup)))
            store = Store(dir: dir, vault: vault, defaults: defaults)
        }

        deinit {
            UserDefaults(suiteName: suite)?.removePersistentDomain(forName: suite)
            try? FileManager.default.removeItem(at: dir)
        }

        func reopen() -> Store { Store(dir: dir, vault: vault, defaults: defaults) }
        func accountBlob() throws -> String { try XCTUnwrap(reopen().accounts["airvpn"]) }
        func account() throws -> KeyAccount { try AirVpn().keyAccount(accountBlob()) }

        func note() throws -> KeyRenewal? {
            guard let bytes = try vault.open(KeyRenewal.Provider.airvpn.file) else { return nil }
            return try JSONDecoder().decode(KeyRenewal.self, from: bytes)
        }

        func provider(_ fake: Fake) -> AirVpn {
            var provider = AirVpn()
            provider.journal = journal
            provider.api = { service, key, query in try await fake.call(service, key, query) }
            provider.pause = { try await fake.pause() }
            provider.status = {
                Data(#"{"servers":[{"public_name":"Fake","country_name":"Test","country_code":"NL","ip_v4_in1":"192.0.2.20","health":"ok","currentload":1}]}"#.utf8)
            }
            return provider
        }

        func run(_ fake: Fake, store: Store? = nil, now: Int64 = AirVpnRenewalTests.now,
                 schedule: RenewalSchedule = .oneWeek, trigger: RenewalSchedule.Trigger = .connect,
                 expect: RenewalRun.Result, file: StaticString = #filePath, line: UInt = #line) async {
            let outcome = await RenewalRun.airvpn(store: store ?? self.store, provider: provider(fake), schedule: schedule,
                                                 trigger: trigger, admission: { .entered(Self.entry) }, clock: { now })
            XCTAssertEqual(outcome, expect, file: file, line: line)
        }
    }
}
