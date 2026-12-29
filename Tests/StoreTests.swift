import CryptoKit
import Darwin
import Observation
import Synchronization
import XCTest

private final class KeyBox: Sendable {
    func testOldSealedSetupDecodesWithoutLinkInformation() throws {
        let old = try JSONEncoder().encode(Setup())
        let decoded = try XCTUnwrap(Running.decodeSealed(old))
        XCTAssertNil(decoded.linked)
        XCTAssertEqual(decoded.setup, Setup())
    }

    let key = Mutex<SymmetricKey?>(SymmetricKey(size: .bits256))
    func withLock<T>(_ f: (inout SymmetricKey?) -> T) -> T { key.withLock { f(&$0) } }
}

/// The store on a temporary folder, sealed with a key the test holds (never the keychain), and its own defaults.
@MainActor
final class StoreTests: XCTestCase {
    func testPickingAnExitForAnAppOrDefaultLeavesTheOldViaAlone() throws {
        let via = Route(id: "old", tsExit: "192.0.2.1", tsName: "Office", via: "entry")
        let entry = Route(id: "entry")
        let s = store()
        for target in ["app:example.app", "default"] {
            s.update { $0 = Setup(routes: [via, entry], defaultRoute: via.id) }
            var result: String?
            s.update { result = try? Automation.pickExit(target, address: "192.0.2.1", name: "Device", signedIn: [], in: &$0) }
            let id = try XCTUnwrap(result)
            XCTAssertNotEqual(id, via.id)
            XCTAssertEqual(s.setup.route(via.id), via)
            XCTAssertNil(s.setup.route(id)?.via)
            XCTAssertEqual(s.setup.route(id)?.tsExit, via.tsExit)
            XCTAssertEqual(target == "default" ? s.setup.defaultRoute : s.setup.apps["example.app"], id)
        }
    }

    func testChoosingAnExitKeepsOtherProfilesAndCopiesASharedRoute() throws {
        let shared = Route(id: "shared", tsExit: "192.0.2.1", tsName: "Original")
        let other = Route(id: "other", tsExit: "192.0.2.2")
        let current = Route(id: "current", tsExit: "192.0.2.3")
        let work = Profile(name: "Work", defaultRoute: other.id, apps: ["example.work": shared.id])
        let s = store()
        s.update {
            $0 = Setup(routes: [other, shared, current], defaultRoute: shared.id, apps: ["example.app": current.id],
                       sites: ["example.org": shared.id], profiles: [work, Profile(name: "Home", defaultRoute: shared.id)], profile: "Home")
        }
        var result: String?
        s.update { result = try? Automation.pickExit("default", address: "192.0.2.1", name: "Device", signedIn: [], in: &$0) }
        XCTAssertEqual(result, shared.id)
        XCTAssertEqual(s.setup.route(shared.id), shared)
        XCTAssertEqual(s.setup.route(current.id)?.tsExit, shared.tsExit)
        s.update { result = try? Automation.pickExit("default", address: "192.0.2.4", name: "New", signedIn: [], in: &$0) }
        let copy = try XCTUnwrap(result)
        XCTAssertNotEqual(copy, shared.id)
        XCTAssertEqual(Automation.exitRoutes(in: s.setup).map(\.tsExit), ["192.0.2.4", "192.0.2.4"])
        XCTAssertEqual(s.setup.route(shared.id), shared)
        XCTAssertEqual(s.setup.route(other.id), other)
        XCTAssertEqual(s.setup.defaultRoute, copy)
        XCTAssertEqual(s.setup.sites["example.org"], copy)
        XCTAssertEqual(s.setup.saved.first { $0.name == work.name }, work)
    }

    func testRefusingAnExplicitRouteWithViaLeavesEveryRouteAndAssignmentAlone() throws {
        let exit = Route(id: "old", tsExit: "192.0.2.1")
        let route = Route(id: "r", via: "entry")
        var setup = Setup(routes: [exit, route, Route(id: "entry")], defaultRoute: exit.id, apps: ["example.app": route.id])
        let before = setup
        XCTAssertThrowsError(try Automation.pickExit(route.id, address: "192.0.2.2", name: "Device", signedIn: [], in: &setup)) {
            XCTAssertEqual($0.localizedDescription, "A Tailscale exit node can't use Via. To use this node, choose “Straight to the server” under Via first.")
        }
        XCTAssertEqual(setup, before)
        try Automation.pickExit(route.id, address: "192.0.2.2", name: "Device", straight: true, signedIn: [], in: &setup)
        XCTAssertNil(setup.route(route.id)?.via)
        XCTAssertEqual(setup.route(route.id)?.tsExit, "192.0.2.2")
        XCTAssertEqual(setup.apps["example.app"], route.id)
    }

    func testStartFreshKeepsAccountCopyAndOwesEveryErase() async throws {
        let vault = Sealed(dir: dir, key: { [key] in key.withLock { $0 } })
        let list = TsAccounts(entries: [TsAccount(id: "abcd1234")])
        let data = try Setup.trustedEncoder().encode(list)
        XCTAssertTrue(vault.write("tailscale.bin", data))
        XCTAssertTrue(vault.write("setup.bin", Data(#"{"version":99}"#.utf8)))
        let s = store()
        XCTAssertEqual(s.tsAccounts.entries.count, 1)
        XCTAssertTrue(s.startFresh())
        XCTAssertFalse(s.setup.pristine, "It replaces a setup that was used")
        await settle()
        XCTAssertEqual(try vault.open("tailscale.bin.newer"), data)
        XCTAssertTrue(Store.credentialFiles.contains("tailscale.bin.newer"))
        XCTAssertTrue(s.tsAccounts.entries.isEmpty)
        XCTAssertTrue(store().tsAccounts.entries.isEmpty)
        XCTAssertEqual(store().pendingErasures, [nil])
    }

    /// The sample route of a new install stays a sample over a restart, until a provider sign-in uses it: signing out
    /// again doesn't make it one.
    func testANewInstallsSampleRouteIsAChoiceOnceAProviderWasSignedIn() async throws {
        let first = store()
        XCTAssertTrue(first.setup.pristine)
        first.update { $0.prefs.stats.toggle() }
        await settle()
        let second = store()
        XCTAssertTrue(second.setup.pristine)
        second.account("mullvad", "fixture-account")
        second.account("mullvad", nil)
        await settle()
        let third = store()
        XCTAssertFalse(third.setup.pristine)
        XCTAssertEqual(NbSignIn.preparingFirstSetup(third.setup, noProviders: true).defaultRoute, Setup().defaultRoute)
    }

    /// A setup that is there but can't be read, or an account left from before, was someone's: no new install.
    func testAReplacedSetupIsNoNewInstall() async throws {
        let vault = Sealed(dir: dir, key: { [key] in key.withLock { $0 } })
        XCTAssertTrue(vault.write("accounts.bin", try JSONEncoder().encode(["mullvad": "fixture-account"])))
        let left = store()
        XCTAssertTrue(left.setup.pristine)
        left.account("mullvad", nil)
        XCTAssertFalse(left.setup.pristine)
        await settle()
        try Data("damaged".utf8).write(to: dir.appending(path: "setup.bin"))
        XCTAssertFalse(store().setup.pristine)
    }

    func testUnknownFormat13DNSIsHeldWithNetbirdSupportOn() async throws {
        let vault = Sealed(dir: dir, key: { [key] in key.withLock { $0 } })
        let setup = Data(#"{"version":13,"prefs":{"dnsRules":[{"names":"lab.example.org","server":"192.0.2.53","via":"future"}]}}"#.utf8)
        XCTAssertTrue(vault.write("setup.bin", setup))
        let file = dir.appending(path: "setup.bin")
        let bytes = try Data(contentsOf: file)
        let launch = Store(dir: dir, vault: vault, defaults: defaults, netbirdSupported: true)
        XCTAssertEqual(launch.setupReadBlock, .newer(format: 13))

        let heldKey = key.withLock { value in let held = value; value = nil; return held }
        let locked = Store(dir: dir, vault: Sealed(dir: dir, key: { [key] in key.withLock { $0 } }),
                           defaults: defaults, netbirdSupported: true)
        XCTAssertTrue(locked.isHeld)
        key.withLock { $0 = heldKey }
        locked.update { $0.prefs.lan.toggle() }
        XCTAssertEqual(locked.setupReadBlock, .newer(format: 13))
        await settle()
        XCTAssertEqual(try Data(contentsOf: file), bytes)
        XCTAssertFalse(exists("setup.bin.bad"))
    }

    func testReadingAnOldTailscaleAccountFileLeavesItsBytesAlone() throws {
        let vault = Sealed(dir: dir, key: { [key] in key.withLock { $0 } })
        let old = TsAccount(id: "abcd1234", home: Home(tailscale: true, nbPrivateKey: "fixture-legacy",
                                                       nbDns: [.init(names: "lab.example.org", servers: [], applies: true)]))
        let legacy = try Setup.trustedEncoder().encode(TsAccounts(entries: [old]))
        XCTAssertTrue(vault.write("tailscale.bin", legacy))
        let path = dir.appending(path: "tailscale.bin")
        let bytes = try Data(contentsOf: path)
        let s = store()
        XCTAssertFalse(s.tsAccountsHeld)
        XCTAssertEqual(s.tsAccounts.entries.first?.home, old.home.withoutNetbird())
        XCTAssertEqual(try Data(contentsOf: path), bytes)
        XCTAssertTrue(s.saveTsAccounts(.init(entries: [old])))
        let saved = try XCTUnwrap(vault.open("tailscale.bin"))
        let stored = try Setup.trustedDecoder().decode(TsAccounts.self, from: saved)
        XCTAssertEqual(stored.entries.first?.home, old.home.withoutNetbird())
    }

    func testLockedAccountFileIsNeverReplacedByTheStandIn() throws {
        let saved = store()
        let first = TsAccount(id: "", login: "ada@example.com", network: "tailnet.example")
        let second = TsAccount(id: "abcd1234")
        XCTAssertTrue(saved.saveTsAccounts(.init(entries: [first, second])))
        let bytes = try Data(contentsOf: dir.appending(path: "tailscale.bin"))
        XCTAssertNil(bytes.range(of: Data(first.login.utf8)))
        let savedKey = key.withLock { $0 }
        key.withLock { $0 = nil }
        let locked = store()
        XCTAssertTrue(locked.tsAccountsHeld)
        key.withLock { $0 = savedKey }
        XCTAssertFalse(locked.saveTsAccounts(.init()))
        locked.reloadHeld()
        XCTAssertEqual(locked.tsAccounts.entries.map(\.id), ["", second.id])
        XCTAssertTrue(locked.saveTsAccounts(.init(entries: [second])))
        XCTAssertEqual(store().tsAccounts.entries.map(\.id), [second.id])
        XCTAssertFalse(locked.saveTsAccounts(.init(entries: Array(repeating: first, count: 9))))
    }

    func testAccountEraseRequestsSurviveRelaunchAndAllSupersedesThem() {
        let s = store()
        s.oweErase(account: "abcd1234")
        XCTAssertEqual(store().pendingErasures, ["abcd1234"])
        s.oweErase(account: "")
        XCTAssertEqual(store().pendingErasures, ["", "abcd1234"])
        s.oweErase(account: nil)
        s.oweErase(account: "")
        XCTAssertEqual(store().pendingErasures, [nil])
        s.extensionWipePending = false
        XCTAssertTrue(store().pendingErasures.isEmpty)
    }

    func testBothAccountsSurviveEitherSideOfSetupWrite() async throws {
        let s = store()
        s.update { $0.home.tailscale = true; $0.localTailscaleName = "first" }
        await settle()
        let original = s.setup
        let second = TsAccount(id: "abcd1234", login: "ada@example.com", network: "tailnet.example")
        var first = TsAccount(id: ""), next = original
        next.useAccount(second, settingAside: &first)
        XCTAssertTrue(s.saveTsAccounts(.init(entries: [first, second])))
        XCTAssertEqual(store().setup, original)
        XCTAssertEqual(store().tsAccounts.entries.count, 2)
        s.update { $0 = next }
        await settle()
        XCTAssertEqual(store().setup.home.tsAccount, second.id)
        XCTAssertEqual(store().tsAccounts.entries.first?.localTailscaleName, "first")
        s.update { $0 = original }
        await settle()
        XCTAssertEqual(store().setup, original)
        XCTAssertEqual(store().tsAccounts.entries.last?.login, second.login)
    }

    func testNewKeyMenuSelectionSurvivesStoreReload() async throws {
        let saved = store()
        let ivpn = NewKeyMenu.selection(for: "ivpn", in: saved)
        let airvpn = NewKeyMenu.selection(for: "airvpn", in: saved)
        XCTAssertEqual(ivpn.wrappedValue, .oneWeek)
        XCTAssertEqual(airvpn.wrappedValue, .never)
        XCTAssertTrue(saved.setup.opts.isEmpty)

        saved.update { $0.opts["ivpn"] = ["port": "auto"] }
        ivpn.wrappedValue = .never
        airvpn.wrappedValue = .twoWeeks
        await settle()

        let reopened = store()
        XCTAssertEqual(NewKeyMenu.selection(for: "ivpn", in: reopened).wrappedValue, .never)
        XCTAssertEqual(NewKeyMenu.selection(for: "airvpn", in: reopened).wrappedValue, .twoWeeks)
        XCTAssertEqual(reopened.setup.opts["ivpn"], ["port": "auto", "rotate": "off"])
        XCTAssertEqual(reopened.setup.opts["airvpn"], ["rotate": "14"])
    }

    func testRenewalInvalidatesDelayedPublication() async throws {
        let lock = try publicationLock()
        let s = store(publicationLock: lock)
        let (owner, ready) = try await readyAccount(s)
        let (permit, descriptor) = try preparePublication(lock)

        let installed = await s.installRenewal(owner, ready)
        XCTAssertTrue(installed)
        XCTAssertEqual(store().accounts["ivpn"], ready.replacement)
        assertPublicationRejected(lock, permit, descriptor)
    }

    func testPendingKeyClearInvalidatesDelayedPublication() async throws {
        let saved = try seedPendingTailscaleKey()
        let lock = try publicationLock()
        let s = store(publicationLock: lock)
        let proof = pendingKeyProof(saved)
        let intent = try XCTUnwrap(s.pendingTailscaleKeyIntent(proof))
        let (permit, descriptor) = try preparePublication(lock)

        let result = await s.clearPendingTailscaleKey(intent) { proof }
        XCTAssertEqual(result, .verified)
        XCTAssertNil(store().setup.home.tsAuthKey)
        assertPublicationRejected(lock, permit, descriptor)
    }

    func testStartFreshInvalidatesDelayedPublication() async throws {
        let vault = Sealed(dir: dir, key: { [key] in key.withLock { $0 } })
        XCTAssertTrue(vault.write("setup.bin", Data(#"{"version":99}"#.utf8)))
        let lock = try publicationLock()
        let s = store(publicationLock: lock)
        XCTAssertTrue(s.newerSetup)
        let (permit, descriptor) = try preparePublication(lock)

        XCTAssertTrue(s.startFresh())
        await settle()
        XCTAssertFalse(store().newerSetup)
        XCTAssertTrue(exists("setup.bin.newer"))
        assertPublicationRejected(lock, permit, descriptor)
    }

    func testEraseInvalidatesDelayedPublication() async throws {
        let lock = try publicationLock()
        let s = store(publicationLock: lock)
        s.account("ivpn", "fixture")
        s.update { $0.defaultRoute = DIRECT }
        await settle()
        XCTAssertTrue(exists("setup.bin"))
        XCTAssertTrue(exists("accounts.bin"))
        let (permit, descriptor) = try preparePublication(lock)

        let erased = await s.forgetAll()
        XCTAssertTrue(erased)
        XCTAssertFalse(exists("setup.bin"))
        XCTAssertFalse(exists("accounts.bin"))
        assertPublicationRejected(lock, permit, descriptor)
    }

    func testAccountSaveInvalidatesPublicationPreparedAtRename() async throws {
        let lock = try publicationLock()
        let prepared = Mutex<PublicationLock.Permit?>(nil)
        let vault = Sealed(dir: dir, beforeRename: { name in
            guard name == "accounts.bin", case .entered(let intent) = lock.invalidate(before: { $0 }) else { return }
            let permit = PublicationLock.Permit(intent: intent, operationDigest: Data(repeating: 1, count: 32))
            guard lock.prepare(permit) == .entered(true) else { return }
            prepared.withLock { $0 = permit }
        }, key: { [key] in key.withLock { $0 } })
        let s = Store(dir: dir, vault: vault, defaults: defaults, publicationLock: lock)
        let descriptor = try XCTUnwrap(lock.openHandoff())

        s.account("ivpn", "replacement")
        await settle()
        XCTAssertEqual(store().accounts["ivpn"], "replacement")
        let permit = try XCTUnwrap(prepared.withLock { $0 })
        assertPublicationRejected(lock, permit, descriptor)
    }

    func testBusyPublicationGatePreservesAccountFileForRetry() async throws {
        let lock = try publicationLock()
        let s = store(publicationLock: lock)
        s.account("ivpn", "initial")
        await settle()
        let (permit, descriptor) = try preparePublication(lock)
        XCTAssertEqual(flock(descriptor.fileDescriptor, LOCK_EX | LOCK_NB), 0)
        defer { _ = flock(descriptor.fileDescriptor, LOCK_UN) }

        let ok = await withCheckedContinuation { continuation in
            s.account("ivpn", "replacement") { continuation.resume(returning: $0) }
        }
        XCTAssertFalse(ok)
        XCTAssertTrue(s.unsaved)
        XCTAssertEqual(store().accounts["ivpn"], "initial")

        XCTAssertEqual(flock(descriptor.fileDescriptor, LOCK_UN), 0)
        s.retrySave()
        await settle()
        XCTAssertFalse(s.unsaved)
        XCTAssertEqual(store().accounts["ivpn"], "replacement")
        assertPublicationRejected(lock, permit, descriptor)
    }

    private func publicationLock() throws -> PublicationLock {
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let file = dir.appending(path: PublicationLock.name)
        XCTAssertTrue(FileManager.default.createFile(atPath: file.path, contents: nil, attributes: [.posixPermissions: 0o600]))
        var info = stat()
        guard lstat(file.path, &info) == 0 else { throw CocoaError(.fileReadNoSuchFile) }
        return PublicationLock(directory: dir, identity: .init(device: info.st_dev, inode: info.st_ino))
    }

    private func preparePublication(_ lock: PublicationLock) throws -> (PublicationLock.Permit, FileHandle) {
        guard case .entered(let intent) = lock.invalidate(before: { $0 }) else { throw CocoaError(.fileWriteUnknown) }
        let permit = PublicationLock.Permit(intent: intent, operationDigest: Data(repeating: 1, count: 32))
        XCTAssertEqual(lock.prepare(permit), .entered(true))
        let descriptor = try XCTUnwrap(lock.openHandoff())
        var reachedRename = false
        XCTAssertEqual(lock.publish(permit, using: descriptor, checking: { true }, rename: {
            reachedRename = true
            return false
        }), .entered(false))
        XCTAssertTrue(reachedRename)
        return (permit, descriptor)
    }

    private func assertPublicationRejected(_ lock: PublicationLock, _ permit: PublicationLock.Permit, _ descriptor: FileHandle) {
        XCTAssertEqual(lock.publish(permit, using: descriptor, checking: { true }, rename: {
            XCTFail("Stale permit reached the publication rename")
            return true
        }), .entered(false))
    }

    func testCommitReceiptRefusesDelayedSetupAndAccountWrites() async throws {
        let s = store()
        s.account("mullvad", "fixture")
        s.update { $0.defaultRoute = DIRECT }
        await settle()
        let initial = await s.committedSetup()
        let old = try XCTUnwrap(initial)

        let gate = DispatchSemaphore(value: 0)
        defer { gate.signal() }
        FileWork.shared.submit { _ = gate.wait(timeout: .now() + .seconds(10)) }
        s.confirmSetup { _ in }
        let pendingSetup = await s.committedSetup()
        XCTAssertNil(pendingSetup)
        s.account("mullvad", "fixture")
        gate.signal()
        await settle()

        let accountGate = DispatchSemaphore(value: 0)
        defer { accountGate.signal() }
        FileWork.shared.submit { _ = accountGate.wait(timeout: .now() + .seconds(10)) }
        s.account("mullvad", "fixture")
        let pendingAccount = await s.committedSetup()
        XCTAssertNil(pendingAccount)
        accountGate.signal()
        await settle()

        let stale = await s.consumeCommitReceipt(old)
        XCTAssertNil(stale)
        let verified = await s.committedSetup()
        XCTAssertNotNil(verified)
    }

    func testCommitReceiptRefusesPartialSaveUntilRetry() async throws {
        let s = store()
        s.account("mullvad", "fixture")
        s.update { $0.defaultRoute = DIRECT }
        await settle()
        let initial = await s.committedSetup()
        let old = try XCTUnwrap(initial)

        s.update { $0.apps["sample.app"] = DIRECT }
        await settle()
        let savedKey = key.withLock { key in
            let saved = key
            key = nil
            return saved
        }
        defer { key.withLock { $0 = savedKey } }
        s.account("mullvad", "updated-fixture")
        await settle()
        key.withLock { $0 = savedKey }
        XCTAssertTrue(s.unsaved)
        XCTAssertEqual(store().setup.apps["sample.app"], DIRECT)
        let partial = await s.committedSetup()
        let stale = await s.consumeCommitReceipt(old)
        XCTAssertNil(partial)
        XCTAssertNil(stale)

        s.retrySave()
        await settle()
        XCTAssertFalse(s.unsaved)
        let repaired = await s.committedSetup()
        let oldAfterRetry = await s.consumeCommitReceipt(old)
        XCTAssertNotNil(repaired)
        XCTAssertNil(oldAfterRetry)
    }

    func testCommitReceiptRejectsSameAccountAfterSignOutAndSignIn() async throws {
        let s = store()
        s.account("mullvad", "fixture")
        s.update { $0.defaultRoute = DIRECT }
        await settle()
        let initial = await s.committedSetup()
        let before = try XCTUnwrap(initial)
        let original = await s.consumeCommitReceipt(before)
        let originalIdentity = try XCTUnwrap(original)
        s.confirmSetup { _ in }
        await settle()
        let predecessor = await s.committedSetup()
        let old = try XCTUnwrap(predecessor)

        s.beginAccountSignOut("mullvad")
        let departing = await s.committedSetup()
        XCTAssertNil(departing)
        s.account("mullvad", nil)
        await settle()
        let removed = await s.committedSetup()
        XCTAssertNil(removed)
        s.account("mullvad", "fixture")
        await settle()
        let current = await s.committedSetup()
        let fresh = try XCTUnwrap(current)
        let stale = await s.consumeCommitReceipt(old)
        let consumed = await s.consumeCommitReceipt(fresh)
        let replay = await s.consumeCommitReceipt(fresh)
        let freshIdentity = try XCTUnwrap(consumed)
        XCTAssertEqual(freshIdentity.storeID, originalIdentity.storeID)
        XCTAssertGreaterThan(freshIdentity.revision, originalIdentity.revision)
        XCTAssertNotEqual(freshIdentity.accountIncarnation, originalIdentity.accountIncarnation)
        XCTAssertNil(stale)
        XCTAssertNil(replay)
    }

    func testCommitReceiptRequiresDurableBookkeepingAndFreshVerificationAfterReopen() async throws {
        let canSync = Mutex(true)
        let vault = Sealed(dir: dir, sync: { canSync.withLock { $0 } }, key: { [key] in key.withLock { $0 } })
        let s = Store(dir: dir, vault: vault, defaults: defaults)
        s.account("mullvad", "fixture")
        s.update { $0.defaultRoute = DIRECT }
        await settle()
        let initial = await s.committedSetup()
        let old = try XCTUnwrap(initial)
        let consumed = await s.consumeCommitReceipt(old)
        let oldIdentity = try XCTUnwrap(consumed)

        canSync.withLock { $0 = false }
        let interrupted = await s.committedSetup()
        XCTAssertNil(interrupted)
        canSync.withLock { $0 = true }
        let recovered = await s.committedSetup()
        let fresh = try XCTUnwrap(recovered)
        let repaired = await s.consumeCommitReceipt(fresh)
        let freshIdentity = try XCTUnwrap(repaired)
        XCTAssertNotEqual(freshIdentity.accountIncarnation, oldIdentity.accountIncarnation)
        let reopened = store()
        let verified = await reopened.committedSetup()
        let current = try XCTUnwrap(verified)
        let reopenedCommit = await reopened.consumeCommitReceipt(current)
        let reopenedIdentity = try XCTUnwrap(reopenedCommit)
        XCTAssertEqual(reopenedIdentity.storeID, freshIdentity.storeID)
        XCTAssertGreaterThan(reopenedIdentity.revision, freshIdentity.revision)
        XCTAssertNotEqual(reopenedIdentity.accountIncarnation, freshIdentity.accountIncarnation)
        let stale = await reopened.consumeCommitReceipt(fresh)
        XCTAssertNil(stale)
    }

    func testTailnetDNSWatchSurvivesEnrolledKeyRetirement() throws {
        let s = store()
        let id = "synthetic-enrollment"
        let control = TsEnrolment.tailscaleControl
        s.update {
            $0.home.tailscale = true
            $0.home.tsAuthKey = "fixture-enrollment-key"
            $0.home.tsEnrolled = id
        }
        let running = s.setup.home
        func current() -> TsDns.Publication.Run? {
            .init(start: 3, watch: 4, credentials: s.tailnetDNSIdentity, running: running, saved: s.setup.home)
        }
        let opened = try XCTUnwrap(current())
        var publication = TsDns.Publication()
        func receive(_ address: String) throws -> TsDns? {
            let report = """
            {"available":true,"controlURL":"\(control)","routes":[{"domain":"corp.example","resolvers":[{"addr":"\(address)"}]}]}
            """
            let run = try XCTUnwrap(TsDns.Publication.Run.forWatch(opened.watch, openedWith: opened, current: current))
            return publication.receive("Running", from: run, current: { current().map { ($0, s.setup.home) } }, read: { report })
        }
        let original = try XCTUnwrap(receive("192.0.2.53"))
        s.update { $0.home.tsDns = original }

        var enrolment = TsEnrolment()
        let now = ContinuousClock.now
        let sealed = EngineWire.Tailscale.SealedIdentity(id: id, control: control, restored: true)
        XCTAssertEqual(enrolment.update(state: "Running", sealed: sealed, enrolled: id, hasKey: true, control: nil, now: now),
                       [.checkKey])
        XCTAssertFalse(enrolment.mayDropKey(id, now: now + .seconds(29)))
        XCTAssertTrue(enrolment.mayDropKey(id, now: now + .seconds(30)))
        let credential = s.tailscaleCredentialIdentity
        let timer = s.tailscaleTimerIdentity
        s.update { $0.home.tsAuthKey = nil }
        XCTAssertGreaterThan(s.tailscaleCredentialIdentity, credential)
        XCTAssertGreaterThan(s.tailscaleTimerIdentity, timer)
        XCTAssertEqual(current(), opened)
        let changed = try XCTUnwrap(receive("192.0.2.54"))
        XCTAssertNotEqual(changed, original)
        XCTAssertTrue(changed.confirmed)
        s.update { $0.home.tsDns = changed }
        XCTAssertNil(try receive("192.0.2.54"))

        s.update { $0.home.tsEnrolled = "other-enrollment" }
        XCTAssertNil(current())
        s.update { $0.home.tsEnrolled = id }
        XCTAssertNotEqual(current(), opened, "Returning to the same marker still invalidates the old watch")
        XCTAssertNil(try receive("192.0.2.55"))
    }

    func testTailscaleTimerChecksRequireTheOriginalOwnerEpisodeAndIdentity() async throws {
        _ = try seedPendingTailscaleKey()
        let s = store()
        let initialKey = s.setup.home.tsAuthKey
        let session = Date(timeIntervalSinceReferenceDate: 100)
        func owner(watch: Int = 1, operation: Int = 1, since: Date? = nil) -> TsEnrolment.Owner {
            .init(watch: watch, operation: operation, identity: s.tailscaleTimerIdentity, session: since ?? session)
        }
        s.update { $0.home.tsEnrolled = "synthetic-enrollment" }
        let original = owner(), episode = UUID(), id = s.setup.home.tsEnrolled
        let check = TsEnrolment.Check(owner: original, episode: episode, id: id)
        XCTAssertTrue(check.owns(current: original, scheduled: original, episode: episode, id: id, cancelled: false))
        XCTAssertFalse(check.owns(current: original, scheduled: original, episode: episode, id: id, cancelled: true))
        XCTAssertFalse(check.owns(current: original, scheduled: original, episode: episode, id: "other", cancelled: false))
        XCTAssertFalse(check.owns(current: original, scheduled: original, episode: UUID(), id: id, cancelled: false))
        XCTAssertFalse(check.owns(current: original, scheduled: nil, episode: episode, id: id, cancelled: false))
        for changed in [owner(watch: 2), owner(operation: 2), owner(since: session.addingTimeInterval(1))] {
            XCTAssertFalse(check.owns(current: changed, scheduled: original, episode: episode, id: id, cancelled: false))
        }

        s.update { $0.home.tsEnrolled = nil }
        let afterClear = owner()
        XCTAssertNil(check.afterForgetting(current: afterClear, scheduled: original, episode: episode, id: nil, cancelled: true))
        XCTAssertNil(check.afterForgetting(current: afterClear, scheduled: original, episode: episode, id: id, cancelled: false))
        XCTAssertNil(check.afterForgetting(current: owner(watch: 2), scheduled: original, episode: episode, id: nil, cancelled: false))
        XCTAssertEqual(check.afterForgetting(current: afterClear, scheduled: original, episode: episode, id: nil, cancelled: false), afterClear)

        let retryEpisode = UUID()
        let retry = TsEnrolment.Check(owner: afterClear, episode: retryEpisode, id: nil)
        XCTAssertTrue(retry.owns(current: afterClear, scheduled: afterClear, episode: retryEpisode, id: nil, cancelled: false))
        XCTAssertNotNil(s.captureTailscaleSubmission(requiresWipe: false))
        XCTAssertFalse(retry.owns(current: owner(), scheduled: afterClear, episode: retryEpisode, id: nil, cancelled: false))
        s.update { $0.home.tsEnrolled = id }
        XCTAssertFalse(check.owns(current: owner(), scheduled: original, episode: episode, id: id, cancelled: false))
        XCTAssertNil(check.afterForgetting(current: owner(), scheduled: original, episode: episode, id: nil, cancelled: false))

        let beforeReplacement = owner()
        s.update { $0.home.tsAuthKey = "synthetic-different-key"; $0.home.tsControlUrl = "https://other.invalid" }
        s.update { $0.home.tsAuthKey = initialKey; $0.home.tsControlUrl = nil }
        XCTAssertEqual(s.setup.home.tsEnrolled, id)
        XCTAssertEqual(s.setup.home.tsAuthKey, initialKey)
        XCTAssertNotEqual(owner(), beforeReplacement)
        let beforeWipe = owner()
        s.extensionWipePending = true
        s.extensionWipePending = false
        XCTAssertNotEqual(owner(), beforeWipe)
        await settle()
    }

    func testTailscaleIssuanceRequiresAProcessLocalActionAndKeepsUnchangedCredentials() async throws {
        _ = try seedPendingTailscaleKey()
        let s = store()
        XCTAssertNil(s.currentTailscaleKeyProof)
        let first = try XCTUnwrap(s.issueTailscaleKeyForConnect())
        XCTAssertEqual(s.currentTailscaleKeyProof, first)
        s.update { $0.home.subnets = ["192.0.2.0/24"] }
        XCTAssertFalse(s.widgetSetupReady)
        XCTAssertEqual(s.currentTailscaleKeyProof, first)
        await settle()

        let second = try XCTUnwrap(s.issueTailscaleKeyForConnect())
        XCTAssertNotEqual(second, first)
        s.update { $0.home.tsEnrolled = "synthetic-enrolled" }
        XCTAssertNil(s.currentTailscaleKeyProof)
        await settle()
        XCTAssertNil(s.issueTailscaleKeyForConnect())

        s.update { $0.home.tsEnrolled = nil }
        XCTAssertNil(s.currentTailscaleKeyProof, "Removing enrollment does not issue authority")
        await settle()
        XCTAssertNotNil(s.issueTailscaleKeyForConnect())
        s.update { $0.home.tsControlUrl = "https://other.invalid" }
        XCTAssertNil(s.currentTailscaleKeyProof)
        await settle()
        XCTAssertNotNil(s.issueTailscaleKeyForConnect())
        s.extensionWipePending = true
        s.extensionWipePending = false
        XCTAssertNil(s.currentTailscaleKeyProof)
        XCTAssertNil(store().currentTailscaleKeyProof)
    }

    func testAcceptedTailscaleKeyUsesTheExactClipboardConfirmingSave() async throws {
        _ = try seedPendingTailscaleKey()
        let s = store()
        let release = DispatchSemaphore(value: 0)
        defer { release.signal() }
        FileWork.shared.submit { _ = release.wait(timeout: .now() + .seconds(10)) }
        s.update { $0.home.tsAuthKey = "synthetic-new-key" }
        let older = try XCTUnwrap(s.captureTailscaleSubmission(requiresWipe: true))
        var cleanups = 0
        s.afterSave("setup") { cleanups += 1 }
        let confirmed = expectation(description: "The clipboard-confirming write settled")
        s.confirmSetup {
            XCTAssertTrue($0)
            confirmed.fulfill()
        }
        let submission = try XCTUnwrap(s.captureTailscaleSubmission(requiresWipe: true))
        XCTAssertNil(s.currentTailscaleKeyProof)
        let stale = await s.finishTailscaleSubmission(older)
        XCTAssertNil(stale)
        // The intentional old-identity erase during this same explicit paste comes before approval.
        XCTAssertTrue(s.requestTailscaleSubmissionWipe(submission, step: .begin))
        XCTAssertTrue(s.requestTailscaleSubmissionWipe(submission, step: .prepare))
        s.extensionWipePending = false
        let waitEntered = expectation(description: "Finishing the accepted submission")
        waitEntered.assertForOverFulfill = false
        let finish = Task {
            await s.finishTailscaleSubmission(submission) { waitEntered.fulfill(); return true }
        }
        await fulfillment(of: [waitEntered], timeout: 5)
        let duplicate = await s.finishTailscaleSubmission(submission) { false }
        XCTAssertNil(duplicate)
        release.signal()

        let proof = await finish.value
        XCTAssertNotNil(proof)
        XCTAssertEqual(s.currentTailscaleKeyProof, proof)
        await fulfillment(of: [confirmed], timeout: 5)
        XCTAssertEqual(cleanups, 1)
        XCTAssertEqual(store().setup.home.tsAuthKey, "synthetic-new-key")
        let replay = await s.finishTailscaleSubmission(submission)
        XCTAssertNil(replay)
    }

    func testErasingAFailedPendingTailscaleSaveReleasesItsWaiterWithoutIssuing() async throws {
        _ = try seedPendingTailscaleKey()
        let s = store()
        let release = DispatchSemaphore(value: 0)
        defer { release.signal() }
        FileWork.shared.submit { _ = release.wait(timeout: .now() + .seconds(10)) }
        s.confirmSetup { _ in }
        let submission = try XCTUnwrap(s.captureTailscaleSubmission(requiresWipe: false))
        let waitEntered = expectation(description: "Submission waits for its unconfirmed write")
        waitEntered.assertForOverFulfill = false
        let finished = expectation(description: "Erase released the outstanding waiter before disk I/O")
        let finish = Task {
            let result = await s.finishTailscaleSubmission(submission) { waitEntered.fulfill(); return true }
            finished.fulfill()
            return result
        }
        await fulfillment(of: [waitEntered], timeout: 5)
        let erase = Task { await s.forgetAll() }
        await fulfillment(of: [finished], timeout: 5)
        // Let the already-queued save fail. Erase itself doesn't require a vault key.
        key.withLock { $0 = nil }
        release.signal()
        let proof = await finish.value
        let erased = await erase.value
        XCTAssertNil(proof)
        XCTAssertTrue(erased)
        XCTAssertNil(s.currentTailscaleKeyProof)
        XCTAssertFalse(s.widgetSetupReady)
        XCTAssertFalse(exists("setup.bin"))
    }

    func testPendingTailscaleSubmissionCannotIssueFromALateDiscardedApproval() async throws {
        _ = try seedPendingTailscaleKey()
        let s = store()
        let release = DispatchSemaphore(value: 0)
        defer { release.signal() }
        FileWork.shared.submit { _ = release.wait(timeout: .now() + .seconds(10)) }
        s.confirmSetup { _ in }
        let submission = try XCTUnwrap(s.captureTailscaleSubmission(requiresWipe: false))
        let waitEntered = expectation(description: "Initial caller authority was checked")
        waitEntered.assertForOverFulfill = false
        var owns = true
        let finish = Task {
            await s.finishTailscaleSubmission(submission) { waitEntered.fulfill(); return owns }
        }
        await fulfillment(of: [waitEntered], timeout: 5)
        owns = false
        release.signal()

        let stale = await finish.value
        XCTAssertNil(stale)
        XCTAssertNil(s.currentTailscaleKeyProof)
        XCTAssertEqual(store().setup.home.tsAuthKey, s.setup.home.tsAuthKey)
    }

    func testUnexpectedTailscaleSubmissionWipesAndRejectedFinishCannotReplay() async throws {
        _ = try seedPendingTailscaleKey()
        let s = store()

        let canceled = try XCTUnwrap(s.captureTailscaleSubmission(requiresWipe: false))
        let rejected = await s.finishTailscaleSubmission(canceled) { false }
        let replay = await s.finishTailscaleSubmission(canceled)
        XCTAssertNil(rejected)
        XCTAssertNil(replay)

        let unrelated = try XCTUnwrap(s.captureTailscaleSubmission(requiresWipe: false))
        s.extensionWipePending = true
        s.extensionWipePending = false
        let afterUnrelated = await s.finishTailscaleSubmission(unrelated)
        XCTAssertNil(afterUnrelated)

        let repeated = try XCTUnwrap(s.captureTailscaleSubmission(requiresWipe: true))
        XCTAssertTrue(s.requestTailscaleSubmissionWipe(repeated, step: .begin))
        XCTAssertFalse(s.requestTailscaleSubmissionWipe(repeated, step: .begin))
        XCTAssertFalse(s.requestTailscaleSubmissionWipe(repeated, step: .prepare))
        let afterRepeated = await s.finishTailscaleSubmission(repeated)
        XCTAssertNil(afterRepeated)

        let incomplete = try XCTUnwrap(s.captureTailscaleSubmission(requiresWipe: true))
        XCTAssertTrue(s.requestTailscaleSubmissionWipe(incomplete, step: .begin))
        let afterIncomplete = await s.finishTailscaleSubmission(incomplete)
        XCTAssertNil(afterIncomplete)
        XCTAssertFalse(s.requestTailscaleSubmissionWipe(incomplete, step: .prepare))

        s.extensionWipePending = false
        let missingErase = try XCTUnwrap(s.captureTailscaleSubmission(requiresWipe: true))
        let withoutOwnErase = await s.finishTailscaleSubmission(missingErase)
        XCTAssertNil(withoutOwnErase)
        let exact = try XCTUnwrap(s.captureTailscaleSubmission(requiresWipe: true))
        XCTAssertTrue(s.requestTailscaleSubmissionWipe(exact, step: .begin))
        XCTAssertTrue(s.requestTailscaleSubmissionWipe(exact, step: .prepare))
        s.extensionWipePending = true
        s.extensionWipePending = false
        let invalidated = await s.finishTailscaleSubmission(exact)
        XCTAssertNil(invalidated)
        XCTAssertNil(s.currentTailscaleKeyProof)

        let successor = try XCTUnwrap(s.captureTailscaleSubmission(requiresWipe: false))
        XCTAssertFalse(s.requestTailscaleSubmissionWipe(exact, step: .begin))
        XCTAssertFalse(s.requestTailscaleSubmissionWipe(exact, step: .prepare))
        XCTAssertFalse(s.extensionWipePending)
        let stale = await s.finishTailscaleSubmission(exact) { false }
        let verified = await s.finishTailscaleSubmission(successor)
        XCTAssertNil(stale)
        XCTAssertNotNil(verified)
        XCTAssertFalse(s.requestTailscaleSubmissionWipe(exact, step: .begin))
        XCTAssertFalse(s.requestTailscaleSubmissionWipe(exact, step: .prepare))
        XCTAssertFalse(s.extensionWipePending)
        XCTAssertEqual(s.currentTailscaleKeyProof, verified)
        s.update { $0.home.tsEnrolled = "synthetic-new-node" }
        XCTAssertFalse(s.requestTailscaleSubmissionWipe(exact, step: .begin))
        XCTAssertFalse(s.requestTailscaleSubmissionWipe(exact, step: .prepare))
        XCTAssertFalse(s.extensionWipePending)
        XCTAssertEqual(s.setup.home.tsEnrolled, "synthetic-new-node")
        await settle()
    }

    func testTailscaleSubmissionDoesNotPublishOverAReentrantSuccessor() async throws {
        _ = try seedPendingTailscaleKey()
        let s = store()
        let original = try XCTUnwrap(s.captureTailscaleSubmission(requiresWipe: false))
        var checks = 0
        var successor: Store.TailscaleSubmission?
        let stale = await s.finishTailscaleSubmission(original) {
            checks += 1
            if checks == 2 { successor = s.captureTailscaleSubmission(requiresWipe: false) }
            return true
        }
        XCTAssertNil(stale)
        let replacement = try XCTUnwrap(successor)
        let current = await s.finishTailscaleSubmission(replacement)
        XCTAssertNotNil(current)
        XCTAssertEqual(s.currentTailscaleKeyProof, current)
    }

    func testPendingTailscaleKeyClearRequiresExactLocalSetup() async throws {
        let saved = try seedPendingTailscaleKey()
        let s = store()
        let oldStamp = s.setupStamp
        let proof = pendingKeyProof(saved)
        let intent = try XCTUnwrap(s.pendingTailscaleKeyIntent(proof))
        let result = await s.clearPendingTailscaleKey(intent) { proof }
        XCTAssertEqual(result, .verified)
        var cleared = saved
        cleared.home.tsAuthKey = nil
        XCTAssertEqual(s.setup, cleared)
        XCTAssertEqual(s.setup.profileSalt, cleared.profileSalt)
        XCTAssertEqual(s.setup.localTailscaleName, cleared.localTailscaleName)
        XCTAssertNotEqual(s.setupStamp, oldStamp)
        XCTAssertTrue(s.widgetSetupReady)
        let reopened = store()
        XCTAssertEqual(reopened.setup, cleared)
        XCTAssertEqual(reopened.setup.profileSalt, saved.profileSalt)
        XCTAssertEqual(reopened.setup.localTailscaleName, saved.localTailscaleName)
        let replay = await s.clearPendingTailscaleKey(intent) { proof }
        XCTAssertEqual(replay, .unchanged)
    }

    func testPendingTailscaleKeyClearRejectsRetainedAndAmbiguousSources() async throws {
        for method in [TsLogin.Method.key, .browser] {
            let saved = try seedPendingTailscaleKey { $0.home.tsMethod = method }
            XCTAssertNil(store().pendingTailscaleKeyIntent(pendingKeyProof(saved)))
        }
        let enrolled = try seedPendingTailscaleKey { $0.home.tsEnrolled = "synthetic-node-id" }
        XCTAssertNil(store().pendingTailscaleKeyIntent(pendingKeyProof(enrolled)))

        let saved = try seedPendingTailscaleKey()
        let s = store()
        let proof = pendingKeyProof(saved)
        let vault = pendingKeyVault()
        let original = try XCTUnwrap(vault.open("setup.bin"))
        let setupFile = dir.appending(path: "setup.bin")
        let foreignSalt = UUID().uuidString
        let variants: [(String, (inout [String: Any]) -> Void)] = [
            ("salt", { $0["profileSalt"] = foreignSalt }),
            ("hostname", { $0["localTailscaleName"] = "synthetic-other-node" }),
            ("unknown field", { $0["syntheticUnknown"] = true }),
            ("malformed method", { root in
                var home = root["home"] as? [String: Any] ?? [:]
                home["tsMethod"] = 1
                root["home"] = home
            }),
        ]
        for (label, alter) in variants {
            // Reload the old exact bytes for each capture; only the disk image changes before the attempt.
            XCTAssertTrue(vault.write("setup.bin", original))
            let intent = try XCTUnwrap(s.pendingTailscaleKeyIntent(proof))
            var root = try XCTUnwrap(JSONSerialization.jsonObject(with: original) as? [String: Any])
            alter(&root)
            XCTAssertTrue(vault.write("setup.bin", try JSONSerialization.data(withJSONObject: root)))
            let disputed = try Data(contentsOf: setupFile)
            let result = await s.clearPendingTailscaleKey(intent) { proof }
            XCTAssertEqual(result, .unchanged, label)
            XCTAssertEqual(try Data(contentsOf: setupFile), disputed, label)
            XCTAssertEqual(s.setup.home.tsAuthKey, saved.home.tsAuthKey, label)
        }
        XCTAssertTrue(vault.write("setup.bin", original))
        let duplicate = try XCTUnwrap(s.pendingTailscaleKeyIntent(proof))
        let text = String(decoding: original, as: UTF8.self)
        XCTAssertTrue(vault.write("setup.bin", Data((text.dropLast() + ",\"profileSalt\":\"" + (saved.profileSalt ?? "") + "\"}").utf8)))
        let duplicated = await s.clearPendingTailscaleKey(duplicate) { proof }
        XCTAssertEqual(duplicated, .unchanged)
    }

    func testPendingTailscaleKeyClearRejectsSetupAndAccountABA() async throws {
        let saved = try seedPendingTailscaleKey()
        let s = store()
        let proof = pendingKeyProof(saved)
        s.account("ivpn", "synthetic-session")
        await settle()
        let accountIntent = try XCTUnwrap(s.pendingTailscaleKeyIntent(proof))
        s.account("ivpn", nil)
        s.account("ivpn", "synthetic-session")
        await settle()
        let staleAccount = await s.clearPendingTailscaleKey(accountIntent) { proof }
        XCTAssertEqual(staleAccount, .unchanged)
        let setupIntent = try XCTUnwrap(s.pendingTailscaleKeyIntent(proof))
        s.update { $0.localTailscaleName = "synthetic-replacement" }
        s.update { $0.localTailscaleName = saved.localTailscaleName }
        let pendingSave = s.pendingTailscaleKeyIntent(proof)
        XCTAssertNil(pendingSave)
        await settle()
        let staleSetup = await s.clearPendingTailscaleKey(setupIntent) { proof }
        XCTAssertEqual(staleSetup, .unchanged)
        XCTAssertEqual(store().setup.home.tsAuthKey, saved.home.tsAuthKey)
    }

    func testPendingTailscaleKeyClearRetryVerifiesRenameAfterReadbackLock() async throws {
        let saved = try seedPendingTailscaleKey()
        let savedKey = key.withLock { $0 }
        let count = Mutex(0)
        let vault = Sealed(dir: dir, sync: { [key] in
            let first = count.withLock { value in value += 1; return value == 1 }
            if first { key.withLock { $0 = nil } }
            return true
        }, key: { [key] in key.withLock { $0 } })
        let s = Store(dir: dir, vault: vault, defaults: defaults)
        let proof = pendingKeyProof(saved)
        let intent = try XCTUnwrap(s.pendingTailscaleKeyIntent(proof))
        let unconfirmed = await s.clearPendingTailscaleKey(intent) { proof }
        XCTAssertEqual(unconfirmed, .unconfirmed)
        XCTAssertNil(s.setup.home.tsAuthKey)
        XCTAssertFalse(s.widgetSetupReady)
        XCTAssertTrue(s.unsaved)
        let file = dir.appending(path: "setup.bin")
        let renamed = try Data(contentsOf: file)
        key.withLock { $0 = savedKey }

        let verified = await s.retryPendingTailscaleKeyClear()
        XCTAssertEqual(verified, .verified)
        XCTAssertEqual(try Data(contentsOf: file), renamed, "Retry only verifies an exact already-installed target")
        XCTAssertTrue(s.widgetSetupReady)
        XCTAssertFalse(s.unsaved)
    }

    func testPendingTailscaleKeyClearDoesNotOverwriteForeignReplacementOnRetryOrSave() async throws {
        let saved = try seedPendingTailscaleKey()
        let s = store()
        refusePendingKeyWriteAtStamp(s)
        defer { try? readOnly(false) }
        let proof = pendingKeyProof(saved)
        let intent = try XCTUnwrap(s.pendingTailscaleKeyIntent(proof))
        let result = await s.clearPendingTailscaleKey(intent) { proof }
        XCTAssertEqual(result, .unconfirmed)
        XCTAssertEqual(store().setup.home.tsAuthKey, saved.home.tsAuthKey)
        try readOnly(false)
        let foreign = try seedPendingTailscaleKey { $0.home.tsAuthKey = "synthetic-foreign-key" }
        let file = dir.appending(path: "setup.bin")
        let expected = try Data(contentsOf: file)
        s.update { $0.home.subnets = ["192.0.2.0/24"] }
        let retried = await s.retryPendingTailscaleKeyClear()
        XCTAssertEqual(retried, .unconfirmed)
        XCTAssertEqual(try Data(contentsOf: file), expected)
        XCTAssertEqual(store().setup.home.tsAuthKey, foreign.home.tsAuthKey)
        XCTAssertEqual(s.setup.home.subnets, ["192.0.2.0/24"])
        XCTAssertTrue(s.unsaved)
        XCTAssertFalse(s.widgetSetupReady)
    }

    func testPendingTailscaleKeyClearPreservesAnUnrelatedEditAcrossRename() async throws {
        let saved = try seedPendingTailscaleKey()
        let first = Mutex(true)
        let entered = expectation(description: "Rename completed before durability check")
        let gate = DispatchSemaphore(value: 0)
        defer { gate.signal() }
        let vault = Sealed(dir: dir, sync: {
            let wait = first.withLock { value in
                let wait = value; value = false; return wait
            }
            if wait {
                entered.fulfill()
                _ = gate.wait(timeout: .now() + .seconds(10))
            }
            return true
        }, key: { [key] in key.withLock { $0 } })
        let s = Store(dir: dir, vault: vault, defaults: defaults)
        let proof = pendingKeyProof(saved)
        let intent = try XCTUnwrap(s.pendingTailscaleKeyIntent(proof))
        let clearing = Task { await s.clearPendingTailscaleKey(intent) { proof } }
        await fulfillment(of: [entered], timeout: 5)
        XCTAssertNil(s.setup.home.tsAuthKey)
        s.update { $0.home.subnets = ["192.0.2.0/24"] }
        XCTAssertTrue(s.unsaved)
        XCTAssertFalse(s.widgetSetupReady)
        var cleanups = 0
        s.afterSave("setup") { cleanups += 1 }
        s.confirmSetup { XCTAssertFalse($0) }
        XCTAssertEqual(cleanups, 0)
        clearing.cancel()
        gate.signal()

        let result = await clearing.value
        XCTAssertEqual(result, .superseded)
        XCTAssertNil(store().setup.home.tsAuthKey)
        XCTAssertEqual(s.setup.home.subnets, ["192.0.2.0/24"])
        XCTAssertTrue(s.unsaved)
        XCTAssertEqual(cleanups, 0)
        let verified = await s.retryPendingTailscaleKeyClear()
        XCTAssertEqual(verified, .verified)
        XCTAssertNil(store().setup.home.tsAuthKey)
        XCTAssertEqual(store().setup.home.subnets, ["192.0.2.0/24"])
        XCTAssertEqual(cleanups, 1)
        let replay = await s.retryPendingTailscaleKeyClear()
        XCTAssertEqual(replay, .unchanged)
        XCTAssertEqual(cleanups, 1)
    }

    func testPendingTailscaleKeyRetryNeedsCurrentProofAfterAFailedRename() async throws {
        let saved = try seedPendingTailscaleKey()
        let s = store()
        refusePendingKeyWriteAtStamp(s)
        defer { try? readOnly(false) }
        let proof = pendingKeyProof(saved)
        let owner = Mutex<PendingTailscaleKeyProof?>(proof)
        let intent = try XCTUnwrap(s.pendingTailscaleKeyIntent(proof))
        let failed = await s.clearPendingTailscaleKey(intent) { owner.withLock { $0 } }
        XCTAssertEqual(failed, .unconfirmed)
        XCTAssertEqual(store().setup.home.tsAuthKey, saved.home.tsAuthKey)
        try readOnly(false)
        owner.withLock { $0 = nil }
        let staleRetry = await s.retryPendingTailscaleKeyClear()
        XCTAssertEqual(staleRetry, .superseded)
        owner.withLock { $0 = proof }
        let replay = await s.retryPendingTailscaleKeyClear()
        XCTAssertEqual(replay, .superseded)
        XCTAssertEqual(store().setup.home.tsAuthKey, saved.home.tsAuthKey)

        // Re-entering the same bytes explicitly is a new local edit, not permission to clear them.
        s.update { $0.home.tsAuthKey = saved.home.tsAuthKey; $0.home.tsEnrolled = "synthetic-new-identity" }
        let savedAgain = await s.retryPendingTailscaleKeyClear()
        XCTAssertEqual(savedAgain, .superseded)
        XCTAssertTrue(s.widgetSetupReady)
        let current = store().setup.home
        XCTAssertEqual(current.tsAuthKey, saved.home.tsAuthKey)
        XCTAssertEqual(current.tsEnrolled, "synthetic-new-identity")
    }

    func testPendingTailscaleKeyClearCannotOutliveEraseDuringPreflight() async throws {
        let saved = try seedPendingTailscaleKey()
        let pauseRead = Mutex(false)
        let started = expectation(description: "Exact setup read entered")
        let released = DispatchSemaphore(value: 0)
        defer { released.signal() }
        let vault = Sealed(dir: dir, key: { [key] in
            let wait = pauseRead.withLock { value in let wait = value; value = false; return wait }
            if wait {
                started.fulfill()
                _ = released.wait(timeout: .now() + .seconds(10))
            }
            return key.withLock { $0 }
        })
        let s = Store(dir: dir, vault: vault, defaults: defaults)
        let proof = pendingKeyProof(saved)
        let intent = try XCTUnwrap(s.pendingTailscaleKeyIntent(proof))
        pauseRead.withLock { $0 = true }
        let attempt = Task { await s.clearPendingTailscaleKey(intent) { proof } }
        await fulfillment(of: [started], timeout: 5)
        let eraseStarted = expectation(description: "Erase invalidated current setup")
        withObservationTracking { _ = s.setup } onChange: { eraseStarted.fulfill() }
        let erase = Task { await s.forgetAll() }
        await fulfillment(of: [eraseStarted], timeout: 5)
        released.signal()
        let skipped = await attempt.value
        let erased = await erase.value
        XCTAssertEqual(skipped, .unchanged)
        XCTAssertTrue(erased)
        XCTAssertFalse(s.widgetSetupReady)
        XCTAssertFalse(exists("setup.bin"))
    }

    func testPendingTailscaleKeyRetryFinishesAProvenPredecessorAfterFailedRename() async throws {
        let saved = try seedPendingTailscaleKey()
        let s = store()
        refusePendingKeyWriteAtStamp(s)
        defer { try? readOnly(false) }
        let proof = pendingKeyProof(saved)
        let intent = try XCTUnwrap(s.pendingTailscaleKeyIntent(proof))
        let failed = await s.clearPendingTailscaleKey(intent) { proof }
        XCTAssertEqual(failed, .unconfirmed)
        XCTAssertFalse(s.widgetSetupReady)
        XCTAssertEqual(store().setup.home.tsAuthKey, saved.home.tsAuthKey)
        try readOnly(false)
        let verified = await s.retryPendingTailscaleKeyClear()
        XCTAssertEqual(verified, .verified)
        XCTAssertNil(store().setup.home.tsAuthKey)
        XCTAssertTrue(s.widgetSetupReady)
    }

    func testPendingTailscaleKeyDoesNotAcceptAnotherValidSetupAsReadback() async throws {
        let saved = try seedPendingTailscaleKey()
        let otherBytes = try Setup.trustedEncoder(includeProfileSalt: true).encode(Store.edited(saved) {
            $0.localTailscaleName = "synthetic-foreign-node"
        })
        let substitute = pendingKeyVault()
        let first = Mutex(true)
        let vault = Sealed(dir: dir, sync: {
            let swap = first.withLock { value in let swap = value; value = false; return swap }
            return !swap || substitute.write("setup.bin", otherBytes)
        }, key: { [key] in key.withLock { $0 } })
        let s = Store(dir: dir, vault: vault, defaults: defaults)
        let proof = pendingKeyProof(saved)
        let intent = try XCTUnwrap(s.pendingTailscaleKeyIntent(proof))
        let failed = await s.clearPendingTailscaleKey(intent) { proof }
        XCTAssertEqual(failed, .unconfirmed)
        XCTAssertFalse(s.widgetSetupReady)
        XCTAssertEqual(try substitute.open("setup.bin"), otherBytes)
        let retry = await s.retryPendingTailscaleKeyClear()
        XCTAssertEqual(retry, .unconfirmed)
        XCTAssertEqual(try substitute.open("setup.bin"), otherBytes)
    }

    func testPendingTailscaleKeyClearFencesReentrantSetupEditAtStampNotification() async throws {
        let saved = try seedPendingTailscaleKey()
        let s = store()
        let proof = pendingKeyProof(saved)
        let intent = try XCTUnwrap(s.pendingTailscaleKeyIntent(proof))
        s.onStamp = { [weak s] in
            s?.onStamp = nil
            s?.update { $0.home.subnets = ["192.0.2.0/24"] }
        }
        let clearing = await s.clearPendingTailscaleKey(intent) { proof }
        XCTAssertEqual(clearing, .superseded)
        XCTAssertTrue(s.unsaved)
        XCTAssertFalse(s.widgetSetupReady)
        XCTAssertEqual(s.setup.home.subnets, ["192.0.2.0/24"])
        let disk = store().setup
        XCTAssertNil(disk.home.tsAuthKey)
        XCTAssertTrue(disk.home.subnets.isEmpty, "Only the first exact clear has verified")
        let retry = await s.retryPendingTailscaleKeyClear()
        XCTAssertEqual(retry, .verified)
        XCTAssertEqual(store().setup.home.subnets, ["192.0.2.0/24"])
    }

    func testPendingTailscaleKeyClearDoesNotClaimThroughReentrantEraseAndNewKey() async throws {
        let saved = try seedPendingTailscaleKey()
        let s = store()
        let proof = pendingKeyProof(saved)
        let intent = try XCTUnwrap(s.pendingTailscaleKeyIntent(proof))
        let file = dir.appending(path: "setup.bin")
        let original = try Data(contentsOf: file)
        s.onStamp = { [weak s] in
            s?.onStamp = nil
            s?.extensionWipePending = true
            s?.update { $0.home.tsAuthKey = "synthetic-new-key" }
        }
        let result = await s.clearPendingTailscaleKey(intent) { proof }
        XCTAssertEqual(result, .superseded)
        XCTAssertEqual(s.setup.home.tsAuthKey, "synthetic-new-key")
        XCTAssertEqual(try Data(contentsOf: file), original)
        XCTAssertFalse(s.widgetSetupReady)
        s.extensionWipePending = false

        let retry = await s.retryPendingTailscaleKeyClear()
        XCTAssertEqual(retry, .superseded)
        XCTAssertEqual(store().setup.home.tsAuthKey, "synthetic-new-key")
        XCTAssertTrue(s.widgetSetupReady)
    }

    func testPendingTailscaleKeyClearRejectsNoOpAccountSaveWithSameStamp() async throws {
        let saved = try seedPendingTailscaleKey()
        let s = store()
        let proof = pendingKeyProof(saved)
        s.account("ivpn", "synthetic-session")
        await settle()
        let stamp = s.setupStamp
        let intent = try XCTUnwrap(s.pendingTailscaleKeyIntent(proof))
        s.account("ivpn", "synthetic-session")
        await settle()
        XCTAssertEqual(s.setupStamp, stamp)
        let result = await s.clearPendingTailscaleKey(intent) { proof }
        XCTAssertEqual(result, .unchanged)
        XCTAssertEqual(store().setup.home.tsAuthKey, saved.home.tsAuthKey)
    }

    func testPendingTailscaleKeyClearCancelledPreflightNeverClaimsSetup() async throws {
        let saved = try seedPendingTailscaleKey()
        let s = store()
        let proof = pendingKeyProof(saved)
        let intent = try XCTUnwrap(s.pendingTailscaleKeyIntent(proof))
        let file = dir.appending(path: "setup.bin")
        let bytes = try Data(contentsOf: file)
        let entered = expectation(description: "Initial witness read before preflight")
        entered.assertForOverFulfill = false
        let gate = DispatchSemaphore(value: 0)
        defer { gate.signal() }
        FileWork.shared.submit { _ = gate.wait(timeout: .now() + .seconds(10)) }
        let clear = Task {
            await s.clearPendingTailscaleKey(intent) { entered.fulfill(); return proof }
        }
        await fulfillment(of: [entered], timeout: 5)
        clear.cancel()
        gate.signal()
        let cancelled = await clear.value
        XCTAssertEqual(cancelled, .unchanged)
        XCTAssertEqual(try Data(contentsOf: file), bytes)
        XCTAssertEqual(s.setup.home.tsAuthKey, saved.home.tsAuthKey)
        XCTAssertFalse(s.unsaved)
        XCTAssertTrue(s.widgetSetupReady)
    }

    func testPendingTailscaleKeyClearRechecksWitnessAndDiskAccountsAfterPreflight() async throws {
        for replaceAccounts in [false, true] {
            let saved = try seedPendingTailscaleKey()
            let vault = pendingKeyVault()
            let accounts = try JSONEncoder().encode(["ivpn": "synthetic-original"])
            XCTAssertTrue(vault.write("accounts.bin", accounts))
            let s = store()
            let (entered, gate) = pausePendingKeyWriteAtStamp(s)
            defer { gate.signal() }
            let proof = pendingKeyProof(saved)
            let live = Mutex<PendingTailscaleKeyProof?>(proof)
            let intent = try XCTUnwrap(s.pendingTailscaleKeyIntent(proof))
            let file = dir.appending(path: "setup.bin")
            let bytes = try Data(contentsOf: file)
            let clear = Task { await s.clearPendingTailscaleKey(intent) { live.withLock { $0 } } }
            await fulfillment(of: [entered], timeout: 5)
            XCTAssertNil(s.setup.home.tsAuthKey, "The provisional setup was claimed before the file write")
            if replaceAccounts {
                XCTAssertTrue(vault.write("accounts.bin", try JSONEncoder().encode(["ivpn": "synthetic-replacement"])))
            } else {
                let changed = pendingKeyProof(saved)
                live.withLock { $0 = changed }
            }
            gate.signal()
            let refused = await clear.value
            XCTAssertEqual(refused, replaceAccounts ? .unconfirmed : .superseded)
            XCTAssertEqual(try Data(contentsOf: file), bytes)
            XCTAssertTrue(s.unsaved)
            XCTAssertFalse(s.widgetSetupReady)
        }
    }

    func testPendingTailscaleKeyClearRevokesOnAccountOrControllerEditAfterClaim() async throws {
        for changeController in [false, true] {
            let saved = try seedPendingTailscaleKey()
            let s = store()
            s.account("ivpn", "synthetic-session")
            await settle()
            let proof = pendingKeyProof(saved)
            let stamp = s.setupStamp
            let (entered, gate) = pausePendingKeyWriteAtStamp(s)
            defer { gate.signal() }
            let intent = try XCTUnwrap(s.pendingTailscaleKeyIntent(proof))
            let file = dir.appending(path: "setup.bin")
            let bytes = try Data(contentsOf: file)
            let clear = Task { await s.clearPendingTailscaleKey(intent) { proof } }
            await fulfillment(of: [entered], timeout: 5)
            if changeController {
                s.update { $0.home.tsControlUrl = "https://other.invalid" }
                XCTAssertEqual(s.setup.home.tsControlUrl, "https://other.invalid")
            } else {
                let claimedStamp = s.setupStamp
                XCTAssertNotEqual(claimedStamp, stamp)
                s.account("ivpn", "synthetic-session")
                XCTAssertEqual(s.setupStamp, claimedStamp)
            }
            gate.signal()
            let result = await clear.value
            await settle()
            let retry = await s.retryPendingTailscaleKeyClear()
            XCTAssertEqual(result, .superseded)
            XCTAssertEqual(retry, .superseded)
            XCTAssertEqual(try Data(contentsOf: file), bytes)
            XCTAssertTrue(s.unsaved)
            XCTAssertFalse(s.widgetSetupReady)
        }
    }

    func testPendingTailscaleKeyClearRefusesHeldOrNewerSetup() async throws {
        let saved = try seedPendingTailscaleKey()
        let proof = pendingKeyProof(saved)
        let beforeLock = key.withLock { value in let original = value; value = nil; return original }
        let held = store()
        XCTAssertTrue(held.isHeld)
        XCTAssertNil(held.pendingTailscaleKeyIntent(proof))
        key.withLock { $0 = beforeLock }
        XCTAssertEqual(held.reloadHeld(), ["setup.bin"])
        XCTAssertNotNil(held.pendingTailscaleKeyIntent(proof))
        let newer = Data(#"{"version":99,"home":{"tsAuthKey":"synthetic-pending-key"}}"#.utf8)
        XCTAssertTrue(pendingKeyVault().write("setup.bin", newer))
        let afterUpgrade = store()
        XCTAssertTrue(afterUpgrade.newerSetup)
        XCTAssertNil(afterUpgrade.pendingTailscaleKeyIntent(proof))
        XCTAssertEqual(try pendingKeyVault().open("setup.bin"), newer)
    }

    func testPendingTailscaleKeyClearTreatsFailedDirectorySyncAsUnconfirmed() async throws {
        let saved = try seedPendingTailscaleKey()
        let canSync = Mutex(false)
        let vault = Sealed(dir: dir, sync: { canSync.withLock { $0 } }, key: { [key] in key.withLock { $0 } })
        let s = Store(dir: dir, vault: vault, defaults: defaults)
        let proof = pendingKeyProof(saved)
        let intent = try XCTUnwrap(s.pendingTailscaleKeyIntent(proof))
        let file = dir.appending(path: "setup.bin")
        let before = try Data(contentsOf: file)
        let unconfirmed = await s.clearPendingTailscaleKey(intent) { proof }
        XCTAssertEqual(unconfirmed, .unconfirmed)
        XCTAssertFalse(s.widgetSetupReady)
        XCTAssertTrue(s.unsaved)
        let renamed = try Data(contentsOf: file)
        XCTAssertNotEqual(renamed, before)
        XCTAssertNil(store().setup.home.tsAuthKey)
        canSync.withLock { $0 = true }

        let verified = await s.retryPendingTailscaleKeyClear()
        XCTAssertEqual(verified, .verified)
        XCTAssertEqual(try Data(contentsOf: file), renamed)
        XCTAssertTrue(s.widgetSetupReady)
    }

    func testPendingTailscaleKeySettlementKeepsReentrantEditUnsaved() async throws {
        for observeReadiness in [false, true] {
            let saved = try seedPendingTailscaleKey()
            let canSync = Mutex(false)
            let vault = Sealed(dir: dir, sync: { canSync.withLock { $0 } }, key: { [key] in key.withLock { $0 } })
            let s = Store(dir: dir, vault: vault, defaults: defaults)
            let proof = pendingKeyProof(saved)
            let owner = Mutex<PendingTailscaleKeyProof?>(proof)
            let intent = try XCTUnwrap(s.pendingTailscaleKeyIntent(proof))
            let interrupted = await s.clearPendingTailscaleKey(intent) { owner.withLock { $0 } }
            XCTAssertEqual(interrupted, .unconfirmed)
            XCTAssertNil(store().setup.home.tsAuthKey, "The exact keyless target was renamed before the failed sync")

            owner.withLock { $0 = nil }
            canSync.withLock { $0 = true }
            let firstEdit = ["192.0.2.0/24"]
            let laterEdit = ["198.51.100.0/24"]
            s.update { $0.home.subnets = firstEdit }
            let observed = Mutex(false)
            let cleanups = Mutex(0)
            withObservationTracking {
                _ = observeReadiness ? s.widgetSetupReady : s.unsaved
            } onChange: {
                observed.withLock { $0 = true }
                MainActor.assumeIsolated {
                    s.afterSave("setup") { cleanups.withLock { $0 += 1 } }
                    s.update { $0.home.subnets = laterEdit }
                }
            }

            let retry = await s.retryPendingTailscaleKeyClear()
            XCTAssertEqual(retry, .superseded, "Verified disk contents never restore the revoked permission")
            XCTAssertTrue(observed.withLock { $0 })
            XCTAssertEqual(s.setup.home.subnets, laterEdit)
            XCTAssertEqual(store().setup.home.subnets, firstEdit)
            XCTAssertNil(s.currentTailscaleKeyProof)
            XCTAssertTrue(s.unsaved)
            XCTAssertFalse(s.widgetSetupReady)
            XCTAssertEqual(cleanups.withLock { $0 }, 0)

            let final = await s.retryPendingTailscaleKeyClear()
            XCTAssertEqual(final, .superseded)
            XCTAssertEqual(store().setup.home.subnets, laterEdit)
            XCTAssertNil(store().setup.home.tsAuthKey)
            XCTAssertFalse(s.unsaved)
            XCTAssertTrue(s.widgetSetupReady)
            XCTAssertEqual(cleanups.withLock { $0 }, 1)
        }
    }

    func testPendingTailscaleKeySettlementKeepsFenceWhenWipeIsRequested() async throws {
        let saved = try seedPendingTailscaleKey()
        let canSync = Mutex(false)
        let vault = Sealed(dir: dir, sync: { canSync.withLock { $0 } }, key: { [key] in key.withLock { $0 } })
        let s = Store(dir: dir, vault: vault, defaults: defaults)
        let proof = pendingKeyProof(saved)
        let intent = try XCTUnwrap(s.pendingTailscaleKeyIntent(proof))
        let interrupted = await s.clearPendingTailscaleKey(intent) { proof }
        XCTAssertEqual(interrupted, .unconfirmed)
        canSync.withLock { $0 = true }
        let file = dir.appending(path: "setup.bin")
        let renamed = try Data(contentsOf: file)
        withObservationTracking { _ = s.widgetSetupReady } onChange: {
            MainActor.assumeIsolated { s.extensionWipePending = true }
        }

        let retry = await s.retryPendingTailscaleKeyClear()
        XCTAssertEqual(retry, .superseded)
        XCTAssertTrue(s.extensionWipePending)
        XCTAssertTrue(s.unsaved)
        XCTAssertFalse(s.widgetSetupReady)
        XCTAssertEqual(try Data(contentsOf: file), renamed)
        let blocked = await s.retryPendingTailscaleKeyClear()
        XCTAssertEqual(blocked, .unconfirmed)

        s.extensionWipePending = false
        let confirmed = await s.retryPendingTailscaleKeyClear()
        XCTAssertEqual(confirmed, .superseded)
        XCTAssertFalse(s.unsaved)
        XCTAssertTrue(s.widgetSetupReady)
        XCTAssertEqual(try Data(contentsOf: file), renamed)
    }

    func testPendingTailscaleKeySettlementKeepsRevokedPredecessorAndDirtyEdit() async throws {
        let saved = try seedPendingTailscaleKey()
        let s = store()
        refusePendingKeyWriteAtStamp(s)
        defer { try? readOnly(false) }
        let proof = pendingKeyProof(saved)
        let owner = Mutex<PendingTailscaleKeyProof?>(proof)
        let intent = try XCTUnwrap(s.pendingTailscaleKeyIntent(proof))
        let file = dir.appending(path: "setup.bin")
        let original = try Data(contentsOf: file)
        let interrupted = await s.clearPendingTailscaleKey(intent) { owner.withLock { $0 } }
        XCTAssertEqual(interrupted, .unconfirmed)
        try readOnly(false)

        owner.withLock { $0 = nil }
        let cleanups = Mutex(0)
        s.afterSave("setup") { cleanups.withLock { $0 += 1 } }
        s.update { $0.home.subnets = ["192.0.2.0/24"] }
        let retry = await s.retryPendingTailscaleKeyClear()
        XCTAssertEqual(retry, .superseded)
        XCTAssertEqual(try Data(contentsOf: file), original)
        XCTAssertEqual(s.setup.home.subnets, ["192.0.2.0/24"])
        XCTAssertNil(s.setup.home.tsAuthKey, "Refusal never publishes the old pending key back into memory")
        XCTAssertNil(s.currentTailscaleKeyProof)
        XCTAssertTrue(s.unsaved)
        XCTAssertFalse(s.widgetSetupReady)
        XCTAssertEqual(cleanups.withLock { $0 }, 0)
    }

    func testPendingTailscaleKeyConfirmationPreservesEdits() async throws {
        let (s, proof, original) = try await revokedPendingKeyWithDirtyEdit()
        let file = dir.appending(path: "setup.bin")
        let legacyRetry = await s.retryPendingTailscaleKeyClear()
        XCTAssertEqual(legacyRetry, .superseded)
        let first = try await pendingKeyResolution(s)
        XCTAssertEqual(try Data(contentsOf: file), original)
        let firstWitness = retirement(first, proof: proof, original: original)
        let declined = await s.confirmPendingTailscaleKeyResolution(first) { nil }
        let replay = await s.confirmPendingTailscaleKeyResolution(first) { firstWitness }
        XCTAssertEqual(declined, .refused)
        XCTAssertEqual(replay, .refused)
        let next = try await pendingKeyResolution(s)
        XCTAssertNotEqual(first.nonce, next.nonce)
        let wrongWitness = await s.confirmPendingTailscaleKeyResolution(next) { firstWitness }
        XCTAssertEqual(wrongWitness, .refused, "Equal original storage does not let the old proof confirm a successor")
        XCTAssertEqual(try Data(contentsOf: file), original)

        let unwritable = try await pendingKeyResolution(s)
        let unwritableWitness = retirement(unwritable, proof: proof, original: original)
        try readOnly(true)
        defer { try? readOnly(false) }
        let failedWrite = await s.confirmPendingTailscaleKeyResolution(unwritable) { unwritableWitness }
        try readOnly(false)
        let failedWriteReplay = await s.confirmPendingTailscaleKeyResolution(unwritable) { unwritableWitness }
        XCTAssertEqual(failedWrite, .refused)
        XCTAssertEqual(failedWriteReplay, .refused)
        XCTAssertEqual(try Data(contentsOf: file), original)

        let cleanups = Mutex(0)
        s.afterSave("setup") { cleanups.withLock { $0 += 1 } }
        s.confirmSetup { XCTAssertFalse($0, "Generic setup save cannot lift the fence") }
        let current = try await pendingKeyResolution(s)
        let witness = retirement(current, proof: proof, original: original)
        let saved = await s.confirmPendingTailscaleKeyResolution(current) { witness }
        XCTAssertEqual(saved, .persisted)
        let after = await s.confirmPendingTailscaleKeyResolution(current) { witness }
        XCTAssertEqual(after, .refused)
        XCTAssertNotEqual(try Data(contentsOf: file), original)
        XCTAssertEqual(store().setup.home.subnets, ["192.0.2.0/24"])
        XCTAssertNil(store().setup.home.tsAuthKey)
        XCTAssertNil(s.currentTailscaleKeyProof)
        XCTAssertFalse(s.unsaved)
        XCTAssertTrue(s.widgetSetupReady)
        XCTAssertEqual(cleanups.withLock { $0 }, 1)
    }

    func testPendingTailscaleKeyConfirmationRechecksImmediatelyBeforeRename() async throws {
        enum Change: CaseIterable { case witness, encryptedPredecessor, cancellation, edit }
        for change in Change.allCases {
            let active = Mutex<PendingTailscaleKeyRetirement?>(nil)
            let cut = Mutex(false)
            let observed = Mutex(false)
            let rewritten = Mutex<Data?>(nil)
            let checkReached = change == .cancellation || change == .edit
                ? expectation(description: "Prepared replacement reaches final predecessor check") : nil
            let held = DispatchSemaphore(value: 0)
            defer { held.signal() }
            let folder = dir!
            let independent = pendingKeyVault()
            let vault = Sealed(dir: folder, key: { [key] in
                if cut.withLock({ $0 }),
                   (try? FileManager.default.contentsOfDirectory(atPath: folder.path))?.contains(where: {
                       $0.hasPrefix(".setup.bin.") && $0.hasSuffix(".tmp")
                   }) == true {
                    cut.withLock { $0 = false }
                    observed.withLock { $0 = true }
                    if change == .encryptedPredecessor,
                       let source = try? independent.open("setup.bin"), independent.write("setup.bin", source) {
                        rewritten.withLock { $0 = try? Data(contentsOf: folder.appending(path: "setup.bin")) }
                    } else if change == .witness {
                        active.withLock { $0 = nil }
                    } else if let checkReached {
                        checkReached.fulfill()
                        _ = held.wait(timeout: .now() + .seconds(10))
                    }
                }
                return key.withLock { $0 }
            })
            let (s, proof, original) = try await revokedPendingKeyWithDirtyEdit(vault: vault)
            let resolution = try await pendingKeyResolution(s)
            let witness = retirement(resolution, proof: proof, original: original)
            active.withLock { $0 = witness }
            cut.withLock { $0 = true }
            let write = Task { await s.confirmPendingTailscaleKeyResolution(resolution) { active.withLock { $0 } } }
            if let checkReached {
                await fulfillment(of: [checkReached], timeout: 5)
                if change == .cancellation { write.cancel() }
                if change == .edit { s.update { $0.home.subnets = ["198.51.100.0/24"] } }
                held.signal()
            }
            let result = await write.value
            XCTAssertTrue(observed.withLock { $0 })
            XCTAssertEqual(result, .refused)
            let expected = change == .encryptedPredecessor ? try XCTUnwrap(rewritten.withLock { $0 }) : original
            XCTAssertEqual(try Data(contentsOf: folder.appending(path: "setup.bin")), expected)
            XCTAssertFalse(try FileManager.default.contentsOfDirectory(atPath: folder.path).contains {
                $0.hasPrefix(".setup.bin.") && $0.hasSuffix(".tmp")
            })
            XCTAssertTrue(s.unsaved)
            XCTAssertFalse(s.widgetSetupReady)
            active.withLock { $0 = witness }
            let replay = await s.confirmPendingTailscaleKeyResolution(resolution) { active.withLock { $0 } }
            XCTAssertEqual(replay, .refused)
        }
    }

    func testPendingTailscaleKeyConfirmationCancellationBeforeWriteConsumesDecision() async throws {
        let (s, proof, original) = try await revokedPendingKeyWithDirtyEdit()
        let resolution = try await pendingKeyResolution(s)
        let witness = retirement(resolution, proof: proof, original: original)
        let entered = expectation(description: "Confirmation reserved while FIFO is blocked")
        let held = DispatchSemaphore(value: 0)
        defer { held.signal() }
        FileWork.shared.submit { _ = held.wait(timeout: .now() + .seconds(10)) }
        let first = Mutex(true)
        let write = Task {
            await s.confirmPendingTailscaleKeyResolution(resolution) {
                if first.withLock({ let value = $0; $0 = false; return value }) { entered.fulfill() }
                return witness
            }
        }
        await fulfillment(of: [entered], timeout: 5)
        let duplicate = await s.confirmPendingTailscaleKeyResolution(resolution) { witness }
        XCTAssertEqual(duplicate, .refused)
        write.cancel()
        held.signal()
        let cancelled = await write.value
        let replay = await s.confirmPendingTailscaleKeyResolution(resolution) { witness }
        XCTAssertEqual(cancelled, .refused)
        XCTAssertEqual(replay, .refused)
        XCTAssertEqual(try Data(contentsOf: dir.appending(path: "setup.bin")), original)
        XCTAssertTrue(s.unsaved)
        XCTAssertFalse(s.widgetSetupReady)
    }

    func testPendingTailscaleKeyConfirmationAfterRenameReportsOnlySavedEdit() async throws {
        for loseDurability in [false, true] {
            let entered = expectation(description: "Replacement renamed before the durability check")
            let held = DispatchSemaphore(value: 0)
            defer { held.signal() }
            let holdNextSync = Mutex(false)
            let canSync = Mutex(!loseDurability)
            let witnessed = Mutex<PendingTailscaleKeyRetirement?>(nil)
            let vault = Sealed(dir: dir, sync: {
                if holdNextSync.withLock({ let value = $0; $0 = false; return value }) {
                    entered.fulfill()
                    _ = held.wait(timeout: .now() + .seconds(10))
                }
                return canSync.withLock { $0 }
            }, key: { [key] in key.withLock { $0 } })
            let (s, proof, original) = try await revokedPendingKeyWithDirtyEdit(vault: vault)
            let resolution = try await pendingKeyResolution(s)
            let witness = retirement(resolution, proof: proof, original: original)
            witnessed.withLock { $0 = witness }
            holdNextSync.withLock { $0 = true }
            let write = Task { await s.confirmPendingTailscaleKeyResolution(resolution) { witnessed.withLock { $0 } } }
            await fulfillment(of: [entered], timeout: 5)
            s.update { $0.home.subnets = ["198.51.100.0/24"] }
            witnessed.withLock { $0 = nil }
            write.cancel()
            held.signal()
            let outcome = await write.value
            XCTAssertEqual(outcome, loseDurability ? .uncertain : .persisted)
            XCTAssertEqual(store().setup.home.subnets, ["192.0.2.0/24"])
            XCTAssertEqual(s.setup.home.subnets, ["198.51.100.0/24"])
            XCTAssertTrue(s.unsaved)
            XCTAssertFalse(s.widgetSetupReady)
            let inspection = await s.inspectPendingTailscaleKeyResolution()
            XCTAssertEqual(inspection, .clearedTarget)
            canSync.withLock { $0 = true }
            let retry = await s.retryPendingTailscaleKeyClear()
            XCTAssertEqual(retry, .superseded)
            XCTAssertFalse(s.unsaved)
            XCTAssertTrue(s.widgetSetupReady)
            XCTAssertEqual(store().setup.home.subnets, ["198.51.100.0/24"])
            XCTAssertNil(s.currentTailscaleKeyProof)
        }
    }

    func testPendingTailscaleKeyConfirmationRejectsChangedSourceOrScope() async throws {
        enum Change: CaseIterable { case equalPlaintext, edit, account, sameKeyAgain, wipe, foreignOwner, locked }
        for change in Change.allCases {
            let (s, proof, original) = try await revokedPendingKeyWithDirtyEdit()
            let vault = pendingKeyVault()
            let resolution = try await pendingKeyResolution(s)
            let savedKey = key.withLock { $0 }
            defer { key.withLock { $0 = savedKey } }
            var attested = proof
            switch change {
            case .equalPlaintext:
                let source = try XCTUnwrap(try vault.open("setup.bin"))
                XCTAssertTrue(vault.write("setup.bin", source))
                XCTAssertEqual(try vault.open("setup.bin"), source)
            case .edit: s.update { $0.home.subnets = ["198.51.100.0/24"] }
            case .account:
                s.account("ivpn", nil)
                await settle()
            case .sameKeyAgain:
                let old = try XCTUnwrap(store().setup.home.tsAuthKey)
                s.update { $0.home.tsAuthKey = old }
                s.update { $0.home.tsAuthKey = nil }
            case .wipe:
                s.extensionWipePending = true
                s.extensionWipePending = false
            case .foreignOwner:
                attested = .init(owner: UUID(), identity: proof.identity, engineEpoch: proof.engineEpoch,
                                 controller: proof.controller, keyFingerprint: proof.keyFingerprint)
            case .locked: key.withLock { $0 = nil }
            }
            let file = dir.appending(path: "setup.bin")
            let expected = try Data(contentsOf: file)
            if change == .equalPlaintext { XCTAssertNotEqual(expected, original) }
            let witness = retirement(resolution, proof: attested, original: original)
            let result = await s.confirmPendingTailscaleKeyResolution(resolution) { witness }
            XCTAssertEqual(result, .refused, "\(change)")
            XCTAssertEqual(try Data(contentsOf: file), expected, "\(change)")
            XCTAssertNil(s.setup.home.tsAuthKey)
            XCTAssertNil(s.currentTailscaleKeyProof)
            XCTAssertTrue(s.unsaved)
            XCTAssertFalse(s.widgetSetupReady)
            if change == .equalPlaintext || change == .sameKeyAgain || change == .wipe || change == .locked {
                let inspection = await s.inspectPendingTailscaleKeyResolution()
                XCTAssertEqual(inspection, .unavailable, "\(change)")
            }
        }
    }

    private func revokedPendingKeyWithDirtyEdit(vault: Sealed? = nil) async throws
        -> (Store, PendingTailscaleKeyProof, Data) {
        let saved = try seedPendingTailscaleKey()
        let original = try Data(contentsOf: dir.appending(path: "setup.bin"))
        let s = Store(dir: dir, vault: vault ?? pendingKeyVault(), defaults: defaults)
        refusePendingKeyWriteAtStamp(s)
        defer { try? readOnly(false) }
        let proof = pendingKeyProof(saved)
        let owner = Mutex<PendingTailscaleKeyProof?>(proof)
        let intent = try XCTUnwrap(s.pendingTailscaleKeyIntent(proof))
        let failed = await s.clearPendingTailscaleKey(intent) { owner.withLock { $0 } }
        XCTAssertEqual(failed, .unconfirmed)
        owner.withLock { $0 = nil }
        try readOnly(false)
        s.update { $0.home.subnets = ["192.0.2.0/24"] }
        return (s, proof, original)
    }

    private func pendingKeyResolution(_ store: Store) async throws -> PendingTailscaleKeyResolution {
        guard case .predecessor(let resolution) = await store.inspectPendingTailscaleKeyResolution() else {
            throw Fail("Expected a candidate for synthetic confirmation")
        }
        return resolution
    }

    private func retirement(_ resolution: PendingTailscaleKeyResolution, proof: PendingTailscaleKeyProof,
                            original: Data) -> PendingTailscaleKeyRetirement {
        .init(nonce: resolution.nonce, operation: resolution.operation, historicalProof: proof,
              encryptedPredecessorDigest: Data(SHA256.hash(data: original)))
    }

    func testPendingTailscaleKeyClearPreservesReentrantObservationEditBeforePublishing() async throws {
        let saved = try seedPendingTailscaleKey()
        let s = store()
        let proof = pendingKeyProof(saved)
        let intent = try XCTUnwrap(s.pendingTailscaleKeyIntent(proof))
        let file = dir.appending(path: "setup.bin")
        let bytes = try Data(contentsOf: file)
        // The readiness change can call an observer before the provisional setup is assigned.
        let first = Mutex(true)
        withObservationTracking { _ = s.widgetSetupReady } onChange: {
            let enter = first.withLock { value in let enter = value; value = false; return enter }
            guard enter else { return }
            MainActor.assumeIsolated {
                s.update { $0.home.subnets = ["192.0.2.0/24"] }
            }
        }
        let superseded = await s.clearPendingTailscaleKey(intent) { proof }
        XCTAssertEqual(superseded, .superseded)
        XCTAssertEqual(s.setup.home.tsAuthKey, saved.home.tsAuthKey)
        XCTAssertEqual(s.setup.home.subnets, ["192.0.2.0/24"])
        XCTAssertEqual(try Data(contentsOf: file), bytes)
        XCTAssertTrue(s.unsaved)
        let pending = await s.retryPendingTailscaleKeyClear()
        XCTAssertEqual(pending, .unchanged)
        s.retrySave()
        await settle()
        XCTAssertEqual(store().setup.home.subnets, ["192.0.2.0/24"])
        XCTAssertEqual(store().setup.home.tsAuthKey, saved.home.tsAuthKey)
    }

    private func refusePendingKeyWriteAtStamp(_ s: Store) {
        let folder = dir!
        s.onStamp = { [weak s] in
            s?.onStamp = nil
            do { try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: folder.path) }
            catch { XCTFail("Could not make the synthetic vault read-only") }
        }
    }

    private func pausePendingKeyWriteAtStamp(_ s: Store) -> (XCTestExpectation, DispatchSemaphore) {
        let entered = expectation(description: "Claimed keyless setup before FIFO persistence")
        let gate = DispatchSemaphore(value: 0)
        s.onStamp = { [weak s] in
            s?.onStamp = nil
            FileWork.shared.submit {
                entered.fulfill()
                _ = gate.wait(timeout: .now() + .seconds(10))
            }
        }
        return (entered, gate)
    }

    private func pendingKeyVault() -> Sealed { Sealed(dir: dir, key: { [key] in key.withLock { $0 } }) }

    private func seedPendingTailscaleKey(_ edit: (inout Setup) -> Void = { _ in }) throws -> Setup {
        var setup = Setup()
        setup.profileSalt = UUID().uuidString
        setup.localTailscaleName = "synthetic-node"
        setup.home.tsControlUrl = "https://control.invalid"
        setup.home.tsAuthKey = "synthetic-pending-key"
        edit(&setup)
        let bytes = try Setup.trustedEncoder(includeProfileSalt: true).encode(setup)
        XCTAssertTrue(pendingKeyVault().write("setup.bin", bytes))
        return setup
    }

    private func pendingKeyProof(_ setup: Setup) -> PendingTailscaleKeyProof {
        PendingTailscaleKeyProof(owner: UUID(), identity: UUID(), engineEpoch: [1, 2],
                                 controller: setup.home.tsControlUrl, keyFingerprint: Running.fingerprint(setup.home.tsAuthKey ?? ""))
    }

    func testWidgetSetupReadinessFollowsOnlyTheLatestVerifiedWrite() async throws {
        let s = store()
        XCTAssertFalse(s.widgetSetupReady)
        s.update { $0.routes = [Route(id: "saved-1")]; $0.defaultRoute = DIRECT }
        await settle()
        XCTAssertTrue(s.widgetSetupReady)
        XCTAssertTrue(store().widgetSetupReady)

        func published() -> [Snapshot.SavedRoute] {
            Snapshot.make(phase: .off, since: nil, pausedUntil: nil, failed: false,
                          edited: s.setup, running: nil, exits: 0, week: [], savedSetupReady: s.widgetSetupReady)
                .visibleSavedRoutes(live: true)
        }
        XCTAssertEqual(published().count, 1)
        let beforeFirst = DispatchSemaphore(value: 0)
        let beforeSecond = DispatchSemaphore(value: 0)
        defer { beforeFirst.signal(); beforeSecond.signal() }
        FileWork.shared.submit { _ = beforeFirst.wait(timeout: .now() + .seconds(10)) }
        let (firstDone, reportFirst) = AsyncStream<Bool>.makeStream()
        var first = firstDone.makeAsyncIterator()
        s.confirmSetup { ok in reportFirst.yield(ok); reportFirst.finish() }
        XCTAssertFalse(s.widgetSetupReady)
        XCTAssertFalse(s.unsaved)
        XCTAssertTrue(published().isEmpty)

        FileWork.shared.submit { _ = beforeSecond.wait(timeout: .now() + .seconds(10)) }
        s.update { $0.routes.append(Route(id: "saved-2")) }
        beforeFirst.signal()
        let oldWriteSucceeded = await first.next()
        XCTAssertEqual(oldWriteSucceeded, true)
        XCTAssertFalse(s.widgetSetupReady)
        XCTAssertFalse(s.unsaved)
        XCTAssertTrue(published().isEmpty)
        beforeSecond.signal()
        await settle()
        XCTAssertTrue(s.widgetSetupReady)
        XCTAssertEqual(published().count, 2)

        try readOnly(true)
        s.update { $0.routes.append(Route(id: "saved-3")) }
        await settle()
        XCTAssertFalse(s.widgetSetupReady)
        XCTAssertTrue(s.unsaved)
        XCTAssertTrue(published().isEmpty)
        try readOnly(false)
        s.retrySave()
        XCTAssertFalse(s.widgetSetupReady)
        await settle()
        XCTAssertTrue(s.widgetSetupReady)
        XCTAssertFalse(s.unsaved)
        XCTAssertEqual(published().count, 3)
    }

    func testWidgetSetupReadinessClearsWhenErasingLoadedSetup() async throws {
        let saved = try seedWidgetSetup()
        let s = store()
        XCTAssertEqual(s.setup.profileSalt, saved.profileSalt)
        XCTAssertTrue(s.widgetSetupReady)
        let gate = DispatchSemaphore(value: 0)
        defer { gate.signal() }
        FileWork.shared.submit { _ = gate.wait(timeout: .now() + .seconds(10)) }
        let (entered, reportEntry) = AsyncStream<Void>.makeStream()
        var entry = entered.makeAsyncIterator()
        withObservationTracking { _ = s.setup } onChange: {
            reportEntry.yield(())
            reportEntry.finish()
        }

        let erase = Task { await s.forgetAll() }
        _ = await entry.next()
        XCTAssertTrue(exists("setup.bin"), "Deletion is still queued")
        XCTAssertFalse(s.widgetSetupReady)
        gate.signal()
        let erased = await erase.value
        XCTAssertTrue(erased)
        XCTAssertFalse(s.widgetSetupReady)
        XCTAssertFalse(exists("setup.bin"))
    }

    func testWidgetSetupReadinessReturnsWhenHeldSetupReopensWithoutMigration() async throws {
        let saved = try seedWidgetSetup()
        let file = dir.appending(path: "setup.bin")
        let bytes = try Data(contentsOf: file)
        let savedKey = key.withLock { state in
            let previous = state
            state = nil
            return previous
        }
        let s = store()
        XCTAssertTrue(s.isHeld)
        XCTAssertFalse(s.widgetSetupReady)
        key.withLock { $0 = savedKey }

        XCTAssertEqual(s.reloadHeld(), ["setup.bin"])
        XCTAssertFalse(s.isHeld)
        XCTAssertEqual(s.setup.profileSalt, saved.profileSalt)
        XCTAssertEqual(s.setup.routes.map(\.id), saved.routes.map(\.id))
        XCTAssertTrue(s.widgetSetupReady)
        await FileWork.shared.drain()
        XCTAssertEqual(try Data(contentsOf: file), bytes)
    }

    func testWidgetSetupReadinessDoesNotTrustAbsentOrNewerSetup() {
        let absent = store()
        XCTAssertFalse(absent.setupStandIn)
        XCTAssertFalse(absent.widgetSetupReady)

        let vault = Sealed(dir: dir, key: { [key] in key.withLock { $0 } })
        XCTAssertTrue(vault.write("setup.bin", Data(#"{"version":99,"routes":[],"defaultRoute":"DIRECT","apps":{}}"#.utf8)))
        let newer = store()
        XCTAssertTrue(newer.newerSetup)
        XCTAssertTrue(newer.setupStandIn)
        XCTAssertFalse(newer.widgetSetupReady)
    }

    private func seedWidgetSetup() throws -> Setup {
        var setup = Setup(routes: [Route(id: "saved-1")], defaultRoute: DIRECT)
        setup.profileSalt = UUID().uuidString
        let vault = Sealed(dir: dir, key: { [key] in key.withLock { $0 } })
        let bytes = try Setup.trustedEncoder(includeProfileSalt: true).encode(setup)
        XCTAssertTrue(vault.write("setup.bin", bytes))
        return setup
    }

    func testWidgetSetupReadinessCannotBeRestoredByAWriteFromBeforeErase() async {
        let s = store()
        s.update { $0.routes = [Route(id: "saved-1")] }
        await settle()
        XCTAssertTrue(s.widgetSetupReady)
        let gate = DispatchSemaphore(value: 0)
        defer { gate.signal() }
        FileWork.shared.submit { _ = gate.wait(timeout: .now() + .seconds(10)) }
        let (writes, reportWrite) = AsyncStream<Bool>.makeStream()
        var write = writes.makeAsyncIterator()
        s.confirmSetup { ok in reportWrite.yield(ok); reportWrite.finish() }
        let (started, reportErase) = AsyncStream<Void>.makeStream()
        var eraseStarted = started.makeAsyncIterator()
        withObservationTracking { _ = s.setup } onChange: {
            reportErase.yield(())
            reportErase.finish()
        }
        let erase = Task { await s.forgetAll() }
        _ = await eraseStarted.next()
        XCTAssertFalse(s.widgetSetupReady)
        gate.signal()
        let confirmed = await write.next()
        let erased = await erase.value
        XCTAssertEqual(confirmed, false)
        XCTAssertTrue(erased)
        XCTAssertFalse(s.widgetSetupReady)
        XCTAssertFalse(s.unsaved)
        XCTAssertTrue(s.setup.routes.isEmpty)
    }


    func testLocalTailscaleNameTrustedSetupOnly() async throws {
        let first = store()
        let name = "synthetic-node"
        first.update { $0.localTailscaleName = name }
        await settle()
        let vault = Sealed(dir: dir, key: { [key] in key.withLock { $0 } })
        let stored = try XCTUnwrap(vault.read("setup.bin"))
        assertFormat8Refuses(stored)
        XCTAssertThrowsError(try Setup.readWithLocalRules(stored, trusted: false)) {
            XCTAssertTrue($0 is Setup.UnsupportedDNSRules)
        }
        XCTAssertEqual(try Setup.trustedDecoder().decode(Setup.self, from: stored).localTailscaleName, name)
        let reopened = store()
        XCTAssertNil(reopened.setupReadBlock)
        XCTAssertEqual(reopened.setup.localTailscaleName, name)
        XCTAssertNil(try Data(contentsOf: dir.appending(path: "setup.bin")).range(of: Data(name.utf8)))

        let portable = JSONEncoder()
        portable.userInfo[Setup.includeProfileSalt] = true
        let exported = try portable.encode(first.setup)
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: exported) as? [String: Any])
        XCTAssertNil(object["localTailscaleName"])
        XCTAssertNotNil(object["profileSalt"])
        let malformed = Data(#"{"localTailscaleName":{},"home":{"tailscale":true}}"#.utf8)
        XCTAssertNil(try JSONDecoder().decode(Setup.self, from: malformed).localTailscaleName)
        let decoded = try Setup.trustedDecoder().decode(Setup.self, from: malformed)
        XCTAssertTrue(decoded.home.tailscale)
        XCTAssertNil(decoded.localTailscaleName)

        first.update { $0.home.tailscale = true }
        Running.save(.init(setup: first.setup, links: [:]), store: first, vault: vault)
        Running.sealed(first.setup, linked: [], store: first, vault: vault)
        let running = await Running.load(store: first, vault: vault)
        XCTAssertEqual(running?.setup.localTailscaleName, name)
        let sealed = await Running.sealedState(store: first, vault: vault)
        XCTAssertEqual(sealed?.setup.localTailscaleName, name)
        XCTAssertEqual(sealed?.linked, [])
        if case .record(let current) = await Running.read(store: first, vault: vault) {
            XCTAssertEqual(current.setup.localTailscaleName, name)
        } else {
            XCTFail("The applied setup must remain available for takeover")
        }
    }

    /// The app's own way into each exit stays with the record of what runs: without it the next start of the app builds
    /// another configuration than the one that runs, and restarts the engine. Read as JSON: a record is what is on disk.
    func testTheRecordOfWhatRunsKeepsTheAppsWayIn() async throws {
        func object(_ s: Running.State) throws -> [String: Any] {
            try XCTUnwrap(JSONSerialization.jsonObject(with: Setup.trustedEncoder().encode(s)) as? [String: Any])
        }
        let first = store()
        first.update { $0.home.tailscale = true }
        let vault = Sealed(dir: dir, key: { [key] in key.withLock { $0 } })
        var written = try object(.init(setup: first.setup, links: [:]))
        written["probe"] = ["port": 23456, "password": "p"]
        let record = try Setup.trustedDecoder().decode(Running.State.self, from: JSONSerialization.data(withJSONObject: written))
        Running.save(record, store: first, vault: vault)
        let running = await Running.load(store: first, vault: vault)
        let probe = try object(XCTUnwrap(running))["probe"] as? [String: Any]
        XCTAssertEqual(probe?["port"] as? Int, 23456)
        XCTAssertEqual(probe?["password"] as? String, "p")
    }

    func testNamedTailscaleSetupIsRefusedByThePreviousBuildAndRoundTrips() throws {
        for tailscale in [false, true] {
            var named = Setup()
            named.home.tailscale = tailscale
            named.localTailscaleName = "synthetic-node"
            named.opts = ["mullvad": ["disguise": "on"]]
            named.prefs.testAllRoutes = false
            let bytes = try Setup.trustedEncoder(includeProfileSalt: true).encode(named)
            XCTAssertEqual(named.format, 11)
            assertFormat8Refuses(bytes)
            let current = try Setup.readWithLocalRules(bytes, trusted: true)
            XCTAssertEqual(current.localTailscaleName, named.localTailscaleName)
            XCTAssertEqual(current.home.tailscale, tailscale)
            XCTAssertEqual(current, named)
        }
    }

    func testNamedFormat11SetupStillValidatesDNSRules() throws {
        var setup = Setup()
        setup.localTailscaleName = "synthetic-node"
        setup.prefs.dnsRules = [DnsRule(names: "lab.example", server: "192.0.2.53", via: .wireGuard)]
        let bytes = try Setup.trustedEncoder().encode(setup)
        assertFormat8Refuses(bytes)
        XCTAssertEqual(try Setup.readWithLocalRules(bytes, trusted: true), setup)
        let portable = try Setup.readWithLocalRules(bytes, trusted: false)
        XCTAssertNil(portable.localTailscaleName)
        XCTAssertEqual(portable.prefs.dnsRules, setup.prefs.dnsRules)

        let malformed = Data(#"{"version":11,"localTailscaleName":"synthetic-node","prefs":{"dnsRules":{}}}"#.utf8)
        XCTAssertThrowsError(try Setup.readWithLocalRules(malformed, trusted: true)) {
            XCTAssertTrue($0 is Setup.UnsupportedDNSRules)
        }
    }

    func testFormat11WithoutDNSRulesRequiresAValidCustomName() throws {
        for name in ["null", "{}", #""bad name""#, #""unbraid""#] {
            let bytes = Data("{\"version\":11,\"localTailscaleName\":\(name)}".utf8)
            XCTAssertThrowsError(try Setup.readWithLocalRules(bytes, trusted: true)) {
                XCTAssertTrue($0 is Setup.UnsupportedDNSRules)
            }
        }
    }

    func testLocalTailscaleNameSurvivesRunningRecordPrune() async {
        let store = store()
        let vault = Sealed(dir: dir, key: { [key] in key.withLock { $0 } })
        let account = Running.fingerprint("synthetic-account")
        var setup = Setup()
        setup.home.tailscale = true
        setup.localTailscaleName = "synthetic-node"
        Running.save(.init(setup: setup, links: [:], accounts: ["mullvad": account]), store: store, vault: vault)
        let before = await Running.load(store: store, vault: vault)
        XCTAssertEqual(before?.setup.localTailscaleName, setup.localTailscaleName)
        XCTAssertEqual(before?.accounts?["mullvad"], account)

        let pruned = await Running.prune("mullvad", account: account, store: store, vault: vault)
        XCTAssertTrue(pruned)
        let after = await Running.load(store: store, vault: vault)
        XCTAssertEqual(after?.setup.localTailscaleName, setup.localTailscaleName)
        XCTAssertEqual(after?.accounts, [:])
    }

    func testProfileSaltPersistsOnlyInSealedSetupAndIsForgotten() async throws {
        let first = store()
        let salt = UUID().uuidString
        first.update { $0.profileSalt = salt; $0.saveAs("Home") }
        await settle()
        let bytes = try Data(contentsOf: dir.appending(path: "setup.bin"))
        XCTAssertNil(bytes.range(of: Data(salt.utf8)))
        let relaunched = store()
        XCTAssertEqual(relaunched.setup.profileSalt, salt)
        XCTAssertEqual(ProfileGeneration.value(relaunched.setup, accounts: relaunched.accounts),
                       ProfileGeneration.value(first.setup, accounts: first.accounts))
        let forgotten = await relaunched.forgetAll()
        XCTAssertTrue(forgotten)
        XCTAssertNil(relaunched.setup.profileSalt)
        XCTAssertNil(store().setup.profileSalt)
    }

    func testSaltRotationIsSavedWithoutChangingEngineSetup() async {
        let s = store()
        s.update { $0.apps["a"] = DIRECT }
        await settle()
        let before = s.setup
        let generation = ProfileGeneration.value(before, accounts: [:])
        s.update { $0.profileSalt = UUID().uuidString }
        XCTAssertEqual(s.setup, before)
        XCTAssertEqual(RunState.revision(s.setup), RunState.revision(before))
        XCTAssertNotEqual(ProfileGeneration.value(s.setup, accounts: [:]), generation)
        await settle()
        XCTAssertEqual(store().setup.profileSalt, s.setup.profileSalt)
    }

    func testOldSetupGetsSaltOnLoadWithoutChangingEngineRevision() async throws {
        let fixture = Data(#"{"routes":[{"id":"main"}],"defaultRoute":"main","apps":{"mail":"DIRECT"},"opts":{}}"#.utf8)
        let old = try JSONDecoder().decode(Setup.self, from: fixture)
        let vault = Sealed(dir: dir, key: { [key] in key.withLock { $0 } })
        XCTAssertTrue(vault.write("setup.bin", fixture))
        let loaded = store()
        XCTAssertNotNil(loaded.setup.profileSalt)
        XCTAssertEqual(RunState.revision(old), RunState.revision(loaded.setup))
        await settle()
        XCTAssertEqual(store().setup.profileSalt, loaded.setup.profileSalt)
    }

    func testReadingGenerationAfterForgetDoesNotRecreateSetup() async throws {
        let s = store()
        XCTAssertNil(s.setup.profileSalt)
        s.update { $0.apps["a"] = DIRECT }
        XCTAssertNotNil(s.setup.profileSalt)
        await settle()
        let oldSalt = s.setup.profileSalt
        let forgotten = await s.forgetAll()
        XCTAssertTrue(forgotten)
        for _ in 0..<3 { XCTAssertEqual(ProfileGeneration.value(s.setup, accounts: s.accounts), "") }
        s.update { _ in }
        await settle()
        XCTAssertFalse(exists("setup.bin"))
        s.update { $0.apps["a"] = DIRECT }
        XCTAssertNotNil(s.setup.profileSalt)
        XCTAssertNotEqual(s.setup.profileSalt, oldSalt)
        await settle()
        XCTAssertTrue(exists("setup.bin"))
    }

    func testOldHeldSetupGetsSaltOnlyAfterUnlock() async throws {
        let vault = Sealed(dir: dir, key: { [key] in key.withLock { $0 } })
        XCTAssertTrue(vault.write("setup.bin", Data(#"{"opts":{},"apps":{"a":"DIRECT"}}"#.utf8)))
        let savedKey = key.withLock { $0 }
        key.withLock { $0 = nil }
        let s = store()
        XCTAssertTrue(s.isHeld)
        XCTAssertNil(s.setup.profileSalt)
        key.withLock { $0 = savedKey }
        XCTAssertEqual(s.reloadHeld(), ["setup.bin"])
        XCTAssertNotNil(s.setup.profileSalt)
        await settle()
        XCTAssertEqual(store().setup.profileSalt, s.setup.profileSalt)
    }

    func testOldPreferencesDecodeWithParallelDefault() throws {
        let old = Data("{\"stats\":true}".utf8)
        let prefs = try JSONDecoder().decode(Prefs.self, from: old)
        XCTAssertTrue(prefs.stats)
        XCTAssertEqual(prefs.testAllRoutes, Prefs().testAllRoutes)
    }

    private var dir: URL!
    private var defaults: UserDefaults!
    private var suite = ""
    private let key = KeyBox()

    override func setUp() async throws {
        dir = FileManager.default.temporaryDirectory.appending(path: "StoreTests-\(UUID().uuidString)")
        suite = "StoreTests-\(UUID().uuidString)"
        defaults = UserDefaults(suiteName: suite)
    }

    override func tearDown() async throws {
        try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
        try? FileManager.default.removeItem(at: dir)
        defaults.removePersistentDomain(forName: suite)
    }

    private func store(publicationLock: PublicationLock? = nil) -> Store {
        let key = key
        return Store(dir: dir, vault: Sealed(dir: dir, key: { key.withLock { $0 } }), defaults: defaults, publicationLock: publicationLock)
    }

    /// Queued writes done, and their reports back on the main actor.
    private func settle() async {
        await FileWork.shared.drain()
        try? await Task.sleep(for: .milliseconds(50))
    }

    private func exists(_ name: String) -> Bool { FileManager.default.fileExists(atPath: dir.appending(path: name).path) }

    private func readyAccount(_ s: Store) async throws -> (KeyRenewal.Owner, KeyRenewal) {
        s.account("ivpn", "initial")
        await settle()
        let owner = try XCTUnwrap(s.renewalOwner(.ivpn))
        let candidate = Data([1])
        guard case .pending(let first) = await s.renewal(owner, .begin(candidate)),
              case .pending(let sent) = await s.renewal(owner, .advance(first, .requested, candidate)),
              case .pending(let ready) = await s.renewal(owner, .ready(sent, "replacement")) else {
            throw Fail("Failed to prepare a replacement")
        }
        return (owner, ready)
    }

    private nonisolated final class RenewalLinkSpy: Provider {
        let id = "ivpn"
        let name = "Fixture"
        let fields: [Field] = []
        let help = ""
        let requests = Mutex(0)

        private func unexpectedRequest() -> Fail {
            requests.withLock { $0 += 1 }
            return Fail("Offline link selection called the provider")
        }

        func signIn(_ input: [String: String]) async throws -> String { throw unexpectedRequest() }
        func countries(_ account: String) async throws -> [Country] { throw unexpectedRequest() }
        func connect(_ loc: Location, _ account: String) async throws -> Link { throw unexpectedRequest() }
        func servers(_ loc: Location, _ account: String, limit: Int) async throws -> [Server] { throw unexpectedRequest() }
        func signOut(_ account: String) async -> Bool { _ = unexpectedRequest(); return false }
        // Deliberately trusts both sets of fixture credentials, so the picker must enforce its own account binding.
        func trusts(_ link: Link, _ account: String) -> Bool { true }
    }

    private func renewalFixtureLink(_ lastOctet: Int) -> Link {
        let ip = "203.0.113.\(lastOctet)"
        let server = Server(name: "Fixture", host: "server-\(lastOctet).example", ip: ip, publicKey: "fixture-peer", load: 0)
        let peer = WgPeer(name: server.name, privateKey: "fixture-key", address: ["10.0.0.2/32"], publicKey: server.publicKey,
                          endpoint: "\(ip):51820", allowedIps: ["0.0.0.0/0"], mtu: 1280)
        return .wg(server, peer)
    }

    func testRenewalIntentAndReplacementKeepOfflineLinkReuseAccountBound() async throws {
        let s = store()
        let spy = RenewalLinkSpy()
        defer { XCTAssertEqual(spy.requests.withLock { $0 }, 0) }
        let route = Route(id: "fixture", loc: Location(provider: spy.id, countryCode: "CH"))
        let setup = Setup(routes: [route], defaultRoute: route.id)
        let kept = renewalFixtureLink(20)
        let cached = renewalFixtureLink(21)
        let replacement = renewalFixtureLink(22)
        s.account(spy.id, "initial")
        await settle()
        let initialAccounts = s.accounts
        let oldKey = LinkPicker.cacheKey(route, account: initialAccounts[spy.id])
        s.rememberLinks([oldKey: cached], from: initialAccounts)
        await settle()

        func pick(_ store: Store, keep: [String: Link]) async throws -> LinkPicker.Result {
            let accounts = store.accounts
            let saved = await store.lastLinks()
            return try await LinkPicker.pick(setup, keep: keep, applied: setup, appliedAccounts: initialAccounts,
                                             accounts: accounts, last: saved, offline: true) { $0 == spy.id ? spy : nil }
        }

        let beforeKept = try await pick(s, keep: [route.id: kept])
        let beforeCache = try await pick(s, keep: [:])
        XCTAssertEqual(beforeKept.links, [route.id: kept])
        XCTAssertEqual(beforeCache.links, [route.id: cached])
        let owner = try XCTUnwrap(s.renewalOwner(.ivpn))
        let request = Data([1])
        guard case .pending(let prepared) = await s.renewal(owner, .begin(request)) else { return XCTFail("Missing intent") }
        XCTAssertEqual(prepared.phase, .prepared)
        XCTAssertEqual(s.accounts, initialAccounts)
        let fromKept = try await pick(s, keep: [route.id: kept])
        XCTAssertEqual(fromKept.links, beforeKept.links)
        let fromCache = try await pick(s, keep: [:])
        XCTAssertEqual(fromCache.links, beforeCache.links)

        guard case .pending(let sent) = await s.renewal(owner, .advance(prepared, .requested, request)),
              case .pending(let ready) = await s.renewal(owner, .ready(sent, "replacement")) else {
            return XCTFail("Missing synthetic replacement")
        }
        let verified = await s.installRenewal(owner, ready)
        XCTAssertTrue(verified)
        let reopened = store()
        for current in [s, reopened] {
            XCTAssertEqual(current.accounts[spy.id], "replacement")
            let stillStored = await current.lastLinks()
            XCTAssertEqual(stillStored[oldKey], cached, "Exercise picker rejection while the old cache still exists")
            let refused = try await pick(current, keep: [route.id: kept])
            XCTAssertTrue(refused.links.isEmpty)
            XCTAssertEqual(refused.blocked[route.id], .waiting)
        }

        let newKey = LinkPicker.cacheKey(route, account: reopened.accounts[spy.id])
        XCTAssertNotEqual(newKey, oldKey)
        reopened.rememberLinks([newKey: replacement], from: reopened.accounts)
        await settle()
        let after = store()
        let saved = await after.lastLinks()
        XCTAssertEqual(saved, [newKey: replacement])
        let fromReplacementCache = try await pick(after, keep: [route.id: kept])
        XCTAssertEqual(fromReplacementCache.links, [route.id: replacement])
    }

    func testRenewalReentryRejectsOldAuthorityAndSignOutEvictsCachedLink() async throws {
        let s = store()
        s.account("airvpn", "unrelated")
        let (owner, ready) = try await readyAccount(s)
        let route = Route(id: "fixture", loc: Location(provider: "ivpn", countryCode: "CH"))
        let unrelated = Route(id: "other", loc: Location(provider: "airvpn", countryCode: "NL"))
        let cacheKey = LinkPicker.cacheKey(route, account: s.accounts["ivpn"])
        let unrelatedKey = LinkPicker.cacheKey(unrelated, account: s.accounts["airvpn"])
        let oldLink = renewalFixtureLink(20)
        let unrelatedLink = renewalFixtureLink(21)
        s.rememberLinks([cacheKey: oldLink, unrelatedKey: unrelatedLink], from: s.accounts)
        await settle()
        let before = await s.lastLinks()
        XCTAssertEqual(before, [cacheKey: oldLink, unrelatedKey: unrelatedLink])

        let originalAccount = try XCTUnwrap(s.accounts["ivpn"])
        s.account("ivpn", originalAccount)
        await settle()
        let successor = try XCTUnwrap(s.renewalOwner(.ivpn))
        XCTAssertNotEqual(successor, owner)
        let stale = await s.installRenewal(owner, ready)
        XCTAssertFalse(stale)
        XCTAssertEqual(s.accounts["ivpn"], originalAccount)

        s.account("ivpn", nil)
        await settle()
        let reopened = store()
        let after = await reopened.lastLinks()
        XCTAssertNil(reopened.accounts["ivpn"])
        XCTAssertEqual(after, [unrelatedKey: unrelatedLink])
    }

    func testReadyAccountSurvivesReopenBeforeAndAfterInstallation() async throws {
        let s = store()
        let (owner, ready) = try await readyAccount(s)
        let early = await s.renewal(owner, .finish(ready))
        XCTAssertEqual(early, .unavailable)
        XCTAssertEqual(s.accounts["ivpn"], "initial")
        let reopened = store(), file = dir.appending(path: owner.provider.file)
        let old = try XCTUnwrap(reopened.renewalOwner(.ivpn))
        let stamp = reopened.setupStamp
        let installed = await reopened.installRenewal(old, ready)
        XCTAssertTrue(installed)
        XCTAssertEqual(reopened.accounts["ivpn"], "replacement")
        XCTAssertNotEqual(reopened.setupStamp, stamp)
        XCTAssertTrue(exists(owner.provider.file))
        XCTAssertNil(try Data(contentsOf: file).range(of: Data("replacement".utf8)))
        let stale = await reopened.renewal(old, .finish(ready))
        XCTAssertEqual(stale, .unavailable)
        let after = store()
        let current = try XCTUnwrap(after.renewalOwner(.ivpn))
        XCTAssertEqual(after.accounts["ivpn"], "replacement")
        let found = await after.renewal(current)
        XCTAssertEqual(found, .pending(ready))
        let duplicate = await after.installRenewal(current, ready)
        XCTAssertFalse(duplicate)
        try readOnly(true)
        let failed = await after.renewal(current, .finish(ready))
        try readOnly(false)
        XCTAssertEqual(failed, .unavailable)
        let finished = await after.renewal(current, .finish(ready))
        XCTAssertEqual(finished, .missing)
        XCTAssertFalse(exists(owner.provider.file))
    }

    func testAQueuedAccountSaveCannotLoseTheReadyRecord() async throws {
        let s = store()
        let (owner, ready) = try await readyAccount(s)
        let release = DispatchSemaphore(value: 0)
        FileWork.shared.submit { release.wait() }
        let other = Task { @MainActor in
            s.account("airvpn", "unrelated")
            release.signal()
        }
        let changed = await s.installRenewal(owner, ready)
        await other.value
        await settle()
        XCTAssertFalse(changed)
        XCTAssertEqual(s.accounts, ["ivpn": "initial", "airvpn": "unrelated"])
        let pending = await s.renewal(owner)
        XCTAssertEqual(pending, .pending(ready))
        let retried = await s.installRenewal(owner, ready)
        XCTAssertTrue(retried)
        XCTAssertEqual(store().accounts, ["ivpn": "replacement", "airvpn": "unrelated"])
    }

    func testReplacementCannotPublishOverANewSignIn() async throws {
        let s = store()
        let (owner, ready) = try await readyAccount(s)
        let release = DispatchSemaphore(value: 0)
        FileWork.shared.submit { release.wait() }
        let signIn = Task { @MainActor in
            s.account("ivpn", "initial")
            release.signal()
        }
        let changed = await s.installRenewal(owner, ready)
        await signIn.value
        await settle()
        XCTAssertFalse(changed)
        XCTAssertEqual(store().accounts["ivpn"], "initial")
        XCTAssertNotEqual(s.renewalOwner(.ivpn), owner)
        let late = await s.installRenewal(owner, ready)
        XCTAssertFalse(late)
        XCTAssertEqual(s.accounts["ivpn"], "initial")
    }

    func testRenewalCannotResurrectAnAccountDuringForget() async throws {
        let s = store()
        let (owner, ready) = try await readyAccount(s)
        let release = DispatchSemaphore(value: 0)
        FileWork.shared.submit { release.wait() }
        let erase = Task { @MainActor in
            release.signal()
            return await s.forgetAll()
        }
        let installed = await s.installRenewal(owner, ready)
        let erased = await erase.value
        XCTAssertFalse(installed)
        XCTAssertTrue(erased)
        XCTAssertTrue(s.accounts.isEmpty)
        XCTAssertTrue(store().accounts.isEmpty)
        XCTAssertFalse(exists(owner.provider.file))
    }

    func testReadyAccountCannotOverwriteADifferentDiskSnapshot() async throws {
        let s = store()
        let (owner, ready) = try await readyAccount(s)
        let stale = store()
        stale.account("airvpn", "unseen")
        await settle()
        let old = try Data(contentsOf: dir.appending(path: "accounts.bin"))
        let installed = await s.installRenewal(owner, ready)
        XCTAssertFalse(installed)
        XCTAssertEqual(try Data(contentsOf: dir.appending(path: "accounts.bin")), old)
        let fresh = store()
        let current = try XCTUnwrap(fresh.renewalOwner(.ivpn))
        let verified = await fresh.installRenewal(current, ready)
        XCTAssertTrue(verified)
        XCTAssertEqual(store().accounts, ["ivpn": "replacement", "airvpn": "unseen"])
    }

    func testRelaunchAfterRenameRejectsThePriorSealEvenAfterCleanup() async throws {
        let (_, ready) = try await readyAccount(store())
        let file = dir.appending(path: "accounts.bin")
        let old = try Data(contentsOf: file)
        let vault = Sealed(dir: dir) { [key] in
            guard (try? Data(contentsOf: file)) == old else { return nil }
            return key.withLock { $0 }
        }
        let interrupted = Store(dir: dir, vault: vault, defaults: defaults)
        let owner = try XCTUnwrap(interrupted.renewalOwner(.ivpn))
        let prior = interrupted.setupStamp
        let installed = await interrupted.installRenewal(owner, ready)
        XCTAssertFalse(installed)
        let replaced = try Data(contentsOf: file)
        XCTAssertNotEqual(replaced, old)
        let recovered = store()
        XCTAssertEqual(recovered.accounts["ivpn"], "replacement")
        let stamp = recovered.setupStamp
        XCTAssertTrue(SetupStamp.valid(stamp))
        XCTAssertNotEqual(stamp, prior)
        XCTAssertEqual(SetupStamp.unattended(sealed: prior, fallbackCopy: false,
                                             noted: .stamp(stamp), hasFallback: false), .refused)
        let current = try XCTUnwrap(recovered.renewalOwner(.ivpn))
        let finished = await recovered.renewal(current, .finish(ready))
        XCTAssertEqual(finished, .missing)
        XCTAssertEqual(try Data(contentsOf: file), replaced)
        let reopened = store()
        XCTAssertEqual(reopened.setupStamp, stamp)
        reopened.update { $0.prefs.killSwitch.toggle() }
        await settle()
        XCTAssertNotEqual(reopened.setupStamp, stamp)
        XCTAssertEqual(store().setupStamp, reopened.setupStamp)
    }

    func testVerifiedRenameSurvivesCancellationDuringReadBack() async throws {
        let (_, ready) = try await readyAccount(store())
        let file = dir.appending(path: "accounts.bin")
        let old = try Data(contentsOf: file)
        let task = Mutex<Task<Bool, Never>?>(nil)
        let vault = Sealed(dir: dir) { [key] in
            if (try? Data(contentsOf: file)) != old { task.withLock { $0?.cancel() } }
            return key.withLock { $0 }
        }
        let s = Store(dir: dir, vault: vault, defaults: defaults)
        let owner = try XCTUnwrap(s.renewalOwner(.ivpn))
        let install = Task { @MainActor in await s.installRenewal(owner, ready) }
        task.withLock { $0 = install }
        let verified = await install.value
        task.withLock { $0 = nil }
        XCTAssertTrue(install.isCancelled)
        XCTAssertTrue(verified)
        XCTAssertEqual(s.accounts["ivpn"], "replacement")
        XCTAssertEqual(store().setupStamp, s.setupStamp)
        XCTAssertTrue(exists(owner.provider.file))
    }

    func testForeignReceiptAndFailedPriorSaveCannotReplaceAnAccount() async throws {
        let s = store()
        let (owner, ready) = try await readyAccount(s)
        let other = KeyRenewal(id: UUID(), provider: ready.provider, source: ready.source,
                               phase: ready.phase, payload: ready.payload)
        let foreign = await s.installRenewal(owner, other)
        XCTAssertFalse(foreign)
        try readOnly(true)
        s.account("airvpn", "unwritten")
        let installed = await s.installRenewal(owner, ready)
        await settle()
        try readOnly(false)
        XCTAssertFalse(installed)
        XCTAssertTrue(s.unsaved)
        XCTAssertEqual(store().accounts, ["ivpn": "initial"])
        s.retrySave()
        await settle()
        let receipt = await s.renewal(owner)
        XCTAssertEqual(receipt, .pending(ready))
        let retried = await s.installRenewal(owner, ready)
        XCTAssertTrue(retried)
        XCTAssertEqual(store().accounts, ["ivpn": "replacement", "airvpn": "unwritten"])
    }

    func testRenewableAccountStampsCannotReturnAfterRemoval() async {
        let s = store()
        var updates = 0
        s.onStamp = { updates += 1 }
        let original = s.setupStamp
        s.account("airvpn", "first")
        let a = s.setupStamp
        XCTAssertNotEqual(a, original)
        s.account("airvpn", "first")
        XCTAssertEqual(s.setupStamp, a)
        s.account("airvpn", nil)
        XCTAssertNotEqual(s.setupStamp, original)
        s.account("airvpn", "first")
        XCTAssertNotEqual(s.setupStamp, a)
        XCTAssertEqual(updates, 3)
        await settle()
        XCTAssertEqual(store().setupStamp, s.setupStamp)
    }

    func testUnverifiedReplacementWaitsForReadBack() async throws {
        let (_, ready) = try await readyAccount(store())
        let file = dir.appending(path: "accounts.bin")
        let old = try Data(contentsOf: file)
        let unlocked = Mutex(false)
        let vault = Sealed(dir: dir) { [key] in
            if !unlocked.withLock({ $0 }), (try? Data(contentsOf: file)) != old { return nil }
            return key.withLock { $0 }
        }
        let s = Store(dir: dir, vault: vault, defaults: defaults)
        let owner = try XCTUnwrap(s.renewalOwner(.ivpn))
        let stamp = s.setupStamp
        try readOnly(true)
        let failed = await s.installRenewal(owner, ready)
        try readOnly(false)
        XCTAssertFalse(failed)
        XCTAssertEqual(try Data(contentsOf: file), old)
        let uncertain = await s.installRenewal(owner, ready)
        XCTAssertFalse(uncertain)
        let replaced = try Data(contentsOf: file)
        XCTAssertNotEqual(replaced, old)
        XCTAssertEqual(s.accounts["ivpn"], "initial")
        XCTAssertEqual(s.setupStamp, stamp)
        XCTAssertTrue(exists(owner.provider.file))
        unlocked.withLock { $0 = true }
        let verified = await s.installRenewal(owner, ready)
        XCTAssertTrue(verified)
        XCTAssertEqual(s.accounts["ivpn"], "replacement")
        XCTAssertEqual(try Data(contentsOf: file), replaced)
    }

    func testRestoredPreparationCannotBeDispatched() async throws {
        let s = store()
        s.account("ivpn", "initial")
        await settle()
        let current = try XCTUnwrap(s.renewalOwner(.ivpn))
        let original = await s.renewal(current, .begin(Data([1])))
        guard case .pending(let prepared) = original else { return XCTFail("No preparation") }
        let reopened = store()
        let owner = try XCTUnwrap(reopened.renewalOwner(.ivpn))
        let seen = await reopened.renewal(owner)
        XCTAssertEqual(seen, original)
        let request = await reopened.renewal(owner, .advance(prepared, .requested, Data([2])))
        XCTAssertEqual(request, .unavailable)
        let kept = await reopened.renewal(owner)
        XCTAssertEqual(kept, original)
    }

    func testEditedSetupCannotAdvanceAStalePreparation() async throws {
        let s = store()
        s.account("airvpn", "initial")
        await settle()
        let owner = try XCTUnwrap(s.renewalOwner(.airvpn))
        let original = await s.renewal(owner, .begin(Data([1])))
        guard case .pending(let prepared) = original else { return XCTFail("No preparation") }
        s.renewStamp()
        let stale = await s.renewal(owner, .advance(prepared, .requested, Data([2])))
        XCTAssertEqual(stale, .unavailable)
        let kept = await s.renewal(owner)
        XCTAssertEqual(kept, original)
    }

    func testIdenticalSignInCannotAdoptAQueuedPreparation() async throws {
        let s = store()
        s.account("ivpn", "initial")
        await settle()
        let owner = try XCTUnwrap(s.renewalOwner(.ivpn))
        let release = DispatchSemaphore(value: 0)
        FileWork.shared.submit { release.wait() }
        let replacement = Task { @MainActor in
            s.account("ivpn", "initial")
            release.signal()
        }
        let response = await s.renewal(owner, .begin(Data([1])))
        await replacement.value
        await settle()
        XCTAssertEqual(response, .unavailable)
        let fresh = try XCTUnwrap(s.renewalOwner(.ivpn))
        let evidence = await s.renewal(fresh)
        guard case .pending(let old) = evidence else { return XCTFail("Missing prior intent") }
        let request = await s.renewal(fresh, .advance(old, .requested, Data([2])))
        XCTAssertEqual(request, .unavailable)
        let kept = await s.renewal(fresh)
        XCTAssertEqual(kept, evidence)
    }

    func testRenewalReservationsAreExclusiveAndCannotReleaseTheirSuccessor() async throws {
        let s = store()
        s.account("ivpn", "initial")
        s.account("airvpn", "other")
        await settle()
        let owner = try XCTUnwrap(s.renewalOwner(.ivpn))
        let other = try XCTUnwrap(s.renewalOwner(.airvpn))
        let first = try XCTUnwrap(s.reserveRenewal(owner, expecting: nil, engine: [1]))
        XCTAssertNil(s.reserveRenewal(owner, expecting: nil, engine: [1]))
        let air = try XCTUnwrap(s.reserveRenewal(other, expecting: nil, engine: [1]))
        let missing = await s.reconcileRenewal(first) { [1] }
        XCTAssertEqual(missing, .absent)
        s.releaseRenewal(first)
        let second = try XCTUnwrap(s.reserveRenewal(owner, expecting: nil, engine: [1]))
        XCTAssertNotEqual(first, second)
        s.releaseRenewal(first)
        let stale = await s.reconcileRenewal(first) { [1] }
        XCTAssertEqual(stale, .superseded)
        let collision = await s.renewal(owner, .begin(Data([1])))
        XCTAssertEqual(collision, .unavailable)
        XCTAssertFalse(exists(owner.provider.file))
        let changed = await s.reconcileRenewal(second) { [2] }
        XCTAssertEqual(changed, .superseded)
        s.account("ivpn", "replaced")
        let invalid = await s.reconcileRenewal(air) { [1] }
        XCTAssertEqual(invalid, .superseded)
        s.releaseRenewal(air)
        await settle()
    }

    func testRenewalObservationRechecksOwnershipAfterBlockedRead() async throws {
        let s = store()
        s.account("ivpn", "initial")
        await settle()
        let owner = try XCTUnwrap(s.renewalOwner(.ivpn))
        let first = try XCTUnwrap(s.reserveRenewal(owner, expecting: nil, engine: [1]))
        let gate = DispatchSemaphore(value: 0)
        FileWork.shared.submit { gate.wait() }
        let signIn = Task { @MainActor in
            defer { gate.signal() }
            s.account("ivpn", "initial")
            let replacement = try XCTUnwrap(s.renewalOwner(.ivpn))
            return try XCTUnwrap(s.reserveRenewal(replacement, expecting: nil, engine: [1]))
        }
        let result = await s.reconcileRenewal(first) { [1] }
        XCTAssertEqual(result, .superseded)
        let second = try await signIn.value
        s.releaseRenewal(first)
        await settle()
        let actual = await s.reconcileRenewal(second) { [1] }
        XCTAssertEqual(actual, .absent)
        s.releaseRenewal(second)
    }

    func testRenewalFactsTrackExactRecordAndInstallation() async throws {
        let s = store()
        s.account("ivpn", "initial")
        await settle()
        let owner = try XCTUnwrap(s.renewalOwner(.ivpn))
        func fact(_ store: Store, _ expected: KeyRenewal?) async throws -> KeyRenewal.Fact {
            let current = try XCTUnwrap(store.renewalOwner(.ivpn))
            let claim = try XCTUnwrap(store.reserveRenewal(current, expecting: expected, engine: [1]))
            defer { store.releaseRenewal(claim) }
            return await store.reconcileRenewal(claim) { [1] }
        }
        guard case .pending(let prepared) = await s.renewal(owner, .begin(Data([1])), engineEpoch: { [1] })
        else { return XCTFail("No preparation") }
        let local = try await fact(s, prepared)
        let restored = try await fact(store(), prepared)
        XCTAssertEqual(local, .preparedHere(prepared))
        XCTAssertEqual(restored, .inherited(prepared))
        guard case .pending(let sent) = await s.renewal(owner, .advance(prepared, .requested, Data([2])), engineEpoch: { [1] })
        else { return XCTFail("No request record") }
        let stale = try await fact(s, prepared)
        let pending = try await fact(s, sent)
        XCTAssertEqual(stale, .superseded)
        XCTAssertEqual(pending, .inherited(sent))
        guard case .pending(let ready) = await s.renewal(owner, .ready(sent, "replacement"))
        else { return XCTFail("No receipt") }
        let before = try await fact(store(), ready)
        XCTAssertEqual(before, .ready(ready))
        let installed = await s.installRenewal(owner, ready)
        XCTAssertTrue(installed)
        let after = try await fact(store(), ready)
        XCTAssertEqual(after, .installed(ready))
        let savedKey = key.withLock { $0 }
        key.withLock { $0 = nil }
        let locked = try await fact(s, ready)
        key.withLock { $0 = savedKey }
        XCTAssertEqual(locked, .unavailable)
        s.account("ivpn", "different")
        await settle()
        let foreign = try await fact(s, nil)
        XCTAssertEqual(foreign, .unavailable)
        XCTAssertTrue(exists(owner.provider.file))
    }

    func testRenewalCannotAcknowledgeARequestAcrossAnEngineChange() async throws {
        let s = store()
        s.account("ivpn", "initial")
        await settle()
        let owner = try XCTUnwrap(s.renewalOwner(.ivpn))
        var epoch = [1]
        guard case .pending(let prepared) = await s.renewal(owner, .begin(Data([1])), engineEpoch: { epoch })
        else { return XCTFail("No preparation") }
        let release = DispatchSemaphore(value: 0)
        FileWork.shared.submit { release.wait() }
        let restart = Task { @MainActor in
            epoch = [2]
            release.signal()
        }
        let request = KeyRenewal.Change.advance(prepared, .requested, Data([2]))
        let result = await s.renewal(owner, request, engineEpoch: { epoch })
        await restart.value
        XCTAssertEqual(result, .unavailable)
        guard case .pending(let sent) = await s.renewal(owner) else { return XCTFail("Lost request") }
        XCTAssertEqual(sent.phase, .requested)
        let retry = await s.renewal(owner, request, engineEpoch: { epoch })
        XCTAssertEqual(retry, .unavailable)
        let held = try XCTUnwrap(s.reserveRenewal(owner, expecting: sent, engine: epoch))
        defer { s.releaseRenewal(held) }
        let fact = await s.reconcileRenewal(held) { epoch }
        XCTAssertEqual(fact, .inherited(sent))
    }

    func testFailedRenewalWriteConsumesPreparation() async throws {
        let s = store()
        s.account("ivpn", "initial")
        await settle()
        let owner = try XCTUnwrap(s.renewalOwner(.ivpn))
        guard case .pending(let note) = await s.renewal(owner, .begin(Data([1])))
        else { return XCTFail("No preparation") }
        let request = KeyRenewal.Change.advance(note, .requested, Data([2]))
        try readOnly(true)
        let first = await s.renewal(owner, request)
        try readOnly(false)
        let replay = await s.renewal(owner, request)
        let kept = await s.renewal(owner)
        XCTAssertEqual(first, .unavailable)
        XCTAssertEqual(replay, .unavailable)
        XCTAssertEqual(kept, .pending(note))
    }

    func testCancelledCleanupCannotReactivateARestoredPreparation() async throws {
        let task = Mutex<Task<KeyRenewal.State, Never>?>(nil)
        let vault = Sealed(dir: dir) { [key] in
            task.withLock { $0?.cancel() }
            return key.withLock { $0 }
        }
        let s = Store(dir: dir, vault: vault, defaults: defaults)
        s.account("ivpn", "initial")
        await settle()
        let owner = try XCTUnwrap(s.renewalOwner(.ivpn))
        guard case .pending(let prepared) = await s.renewal(owner, .begin(Data([1])))
        else { return XCTFail("No preparation") }
        let file = dir.appending(path: owner.provider.file)
        let saved = try Data(contentsOf: file)
        let cleanup = Task { @MainActor in await s.renewal(owner, .finish(prepared)) }
        task.withLock { $0 = cleanup }
        let result = await cleanup.value
        task.withLock { $0 = nil }
        XCTAssertTrue(cleanup.isCancelled)
        XCTAssertEqual(result, .unavailable)
        XCTAssertFalse(exists(owner.provider.file))
        try saved.write(to: file)
        let request = await s.renewal(owner, .advance(prepared, .requested, Data([2])))
        XCTAssertEqual(request, .unavailable)
        XCTAssertEqual(try Data(contentsOf: file), saved)
    }

    func testCancellationDuringPreparationLeavesOnlyRecoveryEvidence() async throws {
        let task = Mutex<Task<KeyRenewal.State, Never>?>(nil)
        let vault = Sealed(dir: dir) { [key] in
            task.withLock { $0?.cancel() }
            return key.withLock { $0 }
        }
        let s = Store(dir: dir, vault: vault, defaults: defaults)
        s.account("ivpn", "initial")
        await settle()
        let owner = try XCTUnwrap(s.renewalOwner(.ivpn))
        let begin = Task { @MainActor in await s.renewal(owner, .begin(Data([1]))) }
        task.withLock { $0 = begin }
        let result = await begin.value
        task.withLock { $0 = nil }
        XCTAssertTrue(begin.isCancelled)
        XCTAssertEqual(result, .unavailable)
        guard case .pending(let prepared) = await s.renewal(owner) else { return XCTFail("No evidence") }
        let request = await s.renewal(owner, .advance(prepared, .requested, Data([2])))
        XCTAssertEqual(request, .unavailable)
        let after = await s.renewal(owner)
        XCTAssertEqual(after, .pending(prepared))
    }

    func testRenewalObservationCannotOutliveForgetOrPermitConcurrentInstallation() async throws {
        let s = store()
        let (owner, ready) = try await readyAccount(s)
        let claim = try XCTUnwrap(s.reserveRenewal(owner, expecting: ready, engine: [1]))
        defer { s.releaseRenewal(claim) }
        let install = await s.installRenewal(owner, ready)
        XCTAssertFalse(install)
        XCTAssertEqual(store().accounts["ivpn"], "initial")
        let gate = DispatchSemaphore(value: 0)
        FileWork.shared.submit { gate.wait() }
        let erase = Task { @MainActor in
            gate.signal()
            return await s.forgetAll()
        }
        let result = await s.reconcileRenewal(claim) { [1] }
        let erased = await erase.value
        XCTAssertTrue(erased)
        XCTAssertEqual(result, .superseded)
        XCTAssertFalse(exists(owner.provider.file))
    }

    func testVerifiedInstallationSurvivesAnEngineChangeWithoutContinuing() async throws {
        let s = store()
        let (owner, ready) = try await readyAccount(s)
        var epoch = [1]
        let gate = DispatchSemaphore(value: 0)
        FileWork.shared.submit { gate.wait() }
        let restart = Task { @MainActor in
            epoch = [2]
            gate.signal()
        }
        let result = await s.installRenewal(owner, ready, engineEpoch: { epoch })
        await restart.value
        XCTAssertEqual(result, .superseded)
        XCTAssertEqual(s.accounts["ivpn"], "replacement")
        XCTAssertEqual(s.accounts, store().accounts)
        XCTAssertTrue(exists(owner.provider.file))
    }

    func testCancelledInstallationWaitingForTheFileQueueKeepsTheOriginal() async throws {
        let s = store()
        let (owner, ready) = try await readyAccount(s)
        let gate = DispatchSemaphore(value: 0)
        FileWork.shared.submit { gate.wait() }
        let install = Task { @MainActor in
            await s.installRenewal(owner, ready, engineEpoch: { [1] })
        }
        let cancel = Task { @MainActor in
            install.cancel()
            gate.signal()
        }
        let result = await install.value
        await cancel.value
        XCTAssertEqual(result, .unverified)
        XCTAssertEqual(s.accounts["ivpn"], "initial")
        XCTAssertEqual(s.accounts, store().accounts)
        XCTAssertTrue(exists(owner.provider.file))
    }

    func testSingleSignOutRetiresOnlyItsOwnConfirmedRecord() async throws {
        let s = store()
        s.account("ivpn", "initial")
        s.account("airvpn", "other")
        await settle()
        let owner = try XCTUnwrap(s.renewalOwner(.ivpn))
        let other = try XCTUnwrap(s.renewalOwner(.airvpn))
        guard case .pending = await s.renewal(owner, .begin(Data([1]))),
              case .pending(let saved) = await s.renewal(other, .begin(Data([2])))
        else { return XCTFail("No records") }
        s.account("ivpn", nil)
        await settle()
        XCTAssertFalse(exists(owner.provider.file))
        let reopened = store()
        XCTAssertEqual(reopened.accounts, ["airvpn": "other"])
        let current = try XCTUnwrap(reopened.renewalOwner(.airvpn))
        let kept = await reopened.renewal(current)
        XCTAssertEqual(kept, .pending(saved))
    }

    func testSignedOutReplacementDropsItsOwnVerifiedReceipt() async throws {
        let s = store()
        let (owner, ready) = try await readyAccount(s)
        let installed = await s.installRenewal(owner, ready)
        XCTAssertTrue(installed)
        XCTAssertTrue(exists(owner.provider.file))
        s.account("ivpn", nil)
        await settle()
        XCTAssertTrue(store().accounts.isEmpty)
        XCTAssertFalse(exists(owner.provider.file))
    }

    func testRetryOfFailedSignOutRetiresTheExactPendingRecord() async throws {
        let s = store()
        let (owner, _) = try await readyAccount(s)
        try readOnly(true)
        s.account("ivpn", nil)
        await settle()
        XCTAssertTrue(s.unsaved)
        XCTAssertTrue(exists(owner.provider.file))
        try readOnly(false)
        XCTAssertEqual(store().accounts["ivpn"], "initial")
        s.retrySave()
        await settle()
        XCTAssertFalse(s.unsaved)
        XCTAssertTrue(store().accounts.isEmpty)
        XCTAssertFalse(exists(owner.provider.file))
    }

    func testSignOutCannotRemoveAnInheritedOrReplacedRenewal() async throws {
        let s = store()
        let (owner, _) = try await readyAccount(s)
        let note = dir.appending(path: owner.provider.file)
        let old = try Data(contentsOf: note)
        let reopened = store()
        reopened.account("ivpn", nil)
        await settle()
        XCTAssertTrue(store().accounts.isEmpty)
        XCTAssertEqual(try Data(contentsOf: note), old)
        reopened.account("ivpn", "initial")
        await settle()
        let fresh = try XCTUnwrap(reopened.renewalOwner(.ivpn))
        let replacement = await reopened.renewal(fresh, .begin(Data([2])))
        XCTAssertEqual(replacement, .unavailable)
        reopened.account("ivpn", nil)
        await settle()
        XCTAssertEqual(try Data(contentsOf: note), old)
        let erased = await reopened.forgetAll()
        XCTAssertTrue(erased)
        XCTAssertFalse(exists(owner.provider.file))
    }

    func testSignOutNeverRetriesAnOlderRemovalAgainstANewRecord() async throws {
        let s = store()
        let (owner, old) = try await readyAccount(s)
        try readOnly(true)
        s.account("ivpn", nil)
        await settle()
        try readOnly(false)
        XCTAssertTrue(s.unsaved)
        let other = store()
        let next = try XCTUnwrap(other.renewalOwner(.ivpn))
        let installed = await other.installRenewal(next, old)
        XCTAssertTrue(installed)
        let adopted = try XCTUnwrap(other.renewalOwner(.ivpn))
        let removed = await other.renewal(adopted, .finish(old))
        XCTAssertEqual(removed, .missing)
        other.account("ivpn", "initial")
        await settle()
        let login = try XCTUnwrap(other.renewalOwner(.ivpn))
        guard case .pending(let newer) = await other.renewal(login, .begin(Data([7])))
        else { return XCTFail("No newer record") }
        XCTAssertNotEqual(newer.id, old.id)
        let file = dir.appending(path: owner.provider.file)
        let bytes = try Data(contentsOf: file)
        s.retrySave()
        await settle()
        XCTAssertEqual(try Data(contentsOf: file), bytes)
    }

    func testSignOutWithFailedDirectorySyncRetainsTheReceipt() async throws {
        let sync = Mutex(true)
        let vault = Sealed(dir: dir, sync: { sync.withLock { $0 } }) { [key] in key.withLock { $0 } }
        let s = Store(dir: dir, vault: vault, defaults: defaults)
        let (owner, _) = try await readyAccount(s)
        let file = dir.appending(path: owner.provider.file)
        let bytes = try Data(contentsOf: file)
        sync.withLock { $0 = false }
        s.account("ivpn", nil)
        await settle()
        XCTAssertTrue(store().accounts.isEmpty)
        XCTAssertEqual(try Data(contentsOf: file), bytes)
        sync.withLock { $0 = true }
        s.account("ivpn", "initial")
        await settle()
        s.account("ivpn", nil)
        await settle()
        XCTAssertEqual(try Data(contentsOf: file), bytes)
    }

    func testUnconfirmedReceiptAndUnlinkNeverReturnSuccess() async throws {
        let sync = Mutex(true)
        let vault = Sealed(dir: dir, sync: { sync.withLock { $0 } }) { [key] in key.withLock { $0 } }
        let s = Store(dir: dir, vault: vault, defaults: defaults)
        s.account("airvpn", "initial")
        await settle()
        let owner = try XCTUnwrap(s.renewalOwner(.airvpn))
        sync.withLock { $0 = false }
        let uncertain = await s.renewal(owner, .begin(Data([1])))
        XCTAssertEqual(uncertain, .unavailable)
        sync.withLock { $0 = true }
        guard case .pending(let note) = await s.renewal(owner) else { return XCTFail("Evidence missing") }
        let advance = await s.renewal(owner, .advance(note, .requested, Data([2])))
        XCTAssertEqual(advance, .unavailable)
        let file = dir.appending(path: owner.provider.file)
        let partial = Sealed(dir: dir, sync: { FileManager.default.fileExists(atPath: file.path) }) { [key] in key.withLock { $0 } }
        let restored = Store(dir: dir, vault: partial, defaults: defaults)
        let login = try XCTUnwrap(restored.renewalOwner(.airvpn))
        let result = await restored.renewal(login, .finish(note))
        XCTAssertEqual(result, .unavailable)
        XCTAssertFalse(exists(owner.provider.file))
        guard case .pending(let next) = await s.renewal(owner, .begin(Data([2])))
        else { return XCTFail("No new record") }
        let retry = await restored.renewal(login, .finish(note))
        XCTAssertEqual(retry, .unavailable)
        let kept = await s.renewal(owner)
        XCTAssertEqual(kept, .pending(next))
    }

    func testChangedReceiptBetweenSignOutAndUnlinkIsPreserved() async throws {
        let path = dir.appending(path: KeyRenewal.Provider.ivpn.file)
        let before = Mutex<Data?>(nil)
        let accountFile = dir.appending(path: "accounts.bin")
        let vault = Sealed(dir: dir, sync: {
            let swap = before.withLock { old -> Bool in
                guard let bytes = old, (try? Data(contentsOf: accountFile)) != bytes else { return false }
                old = nil
                return true
            }
            if swap { try? Data([3, 4]).write(to: path, options: .atomic) }
            return true
        }) { [key] in key.withLock { $0 } }
        let s = Store(dir: dir, vault: vault, defaults: defaults)
        _ = try await readyAccount(s)
        let bytes = try Data(contentsOf: accountFile)
        before.withLock { $0 = bytes }
        s.account("ivpn", nil)
        await settle()
        XCTAssertTrue(store().accounts.isEmpty)
        XCTAssertEqual(try Data(contentsOf: path), Data([3, 4]))
    }

    func testUnsyncedReplacementStaysUnconfirmedUntilReadBack() async throws {
        let sync = Mutex(true)
        let vault = Sealed(dir: dir, sync: { sync.withLock { $0 } }) { [key] in key.withLock { $0 } }
        let s = Store(dir: dir, vault: vault, defaults: defaults)
        let (owner, ready) = try await readyAccount(s)
        sync.withLock { $0 = false }
        let first = await s.installRenewal(owner, ready)
        XCTAssertFalse(first)
        XCTAssertEqual(s.accounts["ivpn"], "initial")
        XCTAssertTrue(exists(owner.provider.file))
        XCTAssertEqual(store().accounts["ivpn"], "replacement")
        let stillPending = await s.installRenewal(owner, ready)
        XCTAssertFalse(stillPending)
        sync.withLock { $0 = true }
        let confirmed = await s.installRenewal(owner, ready)
        XCTAssertTrue(confirmed)
        XCTAssertEqual(s.accounts["ivpn"], "replacement")
        XCTAssertTrue(exists(owner.provider.file))
    }

    func testSingleSignOutKeepsEvidenceIfAccountWasAlreadyAbsentOnDisk() async throws {
        let s = store()
        let (owner, _) = try await readyAccount(s)
        let vault = Sealed(dir: dir) { [key] in key.withLock { $0 } }
        XCTAssertTrue(vault.write("accounts.bin", try JSONEncoder().encode([String: String]())))
        s.account("ivpn", nil)
        await settle()
        XCTAssertTrue(exists(owner.provider.file))
    }

    private func idleRenewal(_ epoch: [Int] = [1, 0, 0]) -> KeyRenewal.Admission? {
        .init(epoch: epoch, phase: .off, testing: false, busy: false, erasing: false)
    }

    private func airForObservation(owned: Bool, key: String = String(repeating: "a", count: 64),
                                   id: String = "current") throws -> String {
        let account = KeyAccount(privateKey: "synthetic", address: [], dns: [], port: 0, mtu: 0,
                                 apiKey: key, deviceId: id, ownDevice: owned)
        return String(decoding: try JSONEncoder().encode(account), as: UTF8.self)
    }

    func testKeyObservationReportsRestoredEvidenceWithoutWriting() async throws {
        let s = store()
        s.account("ivpn", "initial")
        await settle()
        let air = AirCleanup(vault: Sealed(dir: dir, key: { [key] in key.withLock { $0 } }))
        let login = try XCTUnwrap(s.renewalOwner(.ivpn))
        let missing = await s.observeRenewal(login, air: air) { self.idleRenewal() }
        XCTAssertEqual(missing, .absent)
        XCTAssertFalse(exists(login.provider.file))
        guard case .pending(let prepared) = await s.renewal(login, .begin(Data([1])), engineEpoch: { [1, 0, 0] })
        else { return XCTFail("No preparation") }
        let restored = store()
        let owner = try XCTUnwrap(restored.renewalOwner(.ivpn))
        let file = dir.appending(path: owner.provider.file)
        let account = dir.appending(path: "accounts.bin")
        let bytes = try Data(contentsOf: file), identity = try Data(contentsOf: account)
        let here = await s.observeRenewal(login, expecting: prepared, air: air) { self.idleRenewal() }
        XCTAssertEqual(here, .preparedHere(prepared))
        let fact = await restored.observeRenewal(owner, expecting: prepared, air: air) { self.idleRenewal() }
        XCTAssertEqual(fact, .inherited(prepared))
        let saved = key.withLock { $0 }
        key.withLock { $0 = nil }
        let locked = await restored.observeRenewal(owner, air: air) { self.idleRenewal() }
        key.withLock { $0 = saved }
        XCTAssertEqual(locked, .unavailable)
        XCTAssertEqual(try Data(contentsOf: file), bytes)
        XCTAssertEqual(try Data(contentsOf: account), identity)
        restored.account("ivpn", "foreign")
        await settle()
        let other = try XCTUnwrap(restored.renewalOwner(.ivpn))
        let foreign = await restored.observeRenewal(other, air: air) { self.idleRenewal() }
        XCTAssertEqual(foreign, .unavailable)
        XCTAssertEqual(try Data(contentsOf: file), bytes)
    }

    func testObservationRequiresAnIdleConnectionAndStableSetup() async throws {
        let s = store()
        s.account("ivpn", "initial")
        await settle()
        let air = AirCleanup(vault: Sealed(dir: dir, key: { [key] in key.withLock { $0 } }))
        let owner = try XCTUnwrap(s.renewalOwner(.ivpn))
        for phase in [Snapshot.Phase.on, .connecting, .paused] {
            XCTAssertNil(KeyRenewal.Admission(epoch: [1], phase: phase, testing: false, busy: false, erasing: false))
        }
        XCTAssertNil(KeyRenewal.Admission(epoch: [1], phase: .off, testing: true, busy: false, erasing: false))
        XCTAssertNil(KeyRenewal.Admission(epoch: [1], phase: .off, testing: false, busy: true, erasing: false))
        XCTAssertNil(KeyRenewal.Admission(epoch: [1], phase: .off, testing: false, busy: false, erasing: true))
        defaults.set(["active": true], forKey: "pause")
        let paused = await s.observeRenewal(owner, air: air) { self.idleRenewal() }
        XCTAssertEqual(paused, .unavailable)
        XCTAssertEqual(defaults.dictionary(forKey: "pause")?.count, 1)
        defaults.removeObject(forKey: "pause")
        var epoch = [1]
        for edit in 0..<4 {
            let release = DispatchSemaphore(value: 0)
            FileWork.shared.submit { _ = release.wait(timeout: .now() + .seconds(5)) }
            let change = Task { @MainActor in
                defer { release.signal() }
                if edit == 0 { epoch = [2] }
                if edit == 1 { s.renewStamp() }
                if edit == 2 { s.extensionWipePending = true }
                if edit == 3 { defaults.removeObject(forKey: "setupStamp") }
            }
            let fact = await s.observeRenewal(owner, air: air) { self.idleRenewal(epoch) }
            await change.value
            XCTAssertEqual(fact, .superseded)
            if edit == 2 { s.extensionWipePending = false }
        }
        XCTAssertNil(defaults.string(forKey: "setupStamp"))
        let missingSeed = await s.observeRenewal(owner, air: air) { self.idleRenewal() }
        XCTAssertEqual(missingSeed, .unavailable)
        XCTAssertNil(defaults.string(forKey: "setupStamp"))
    }

    func testObservationRequiresOwnedAirDeviceAndNoCleanupClaim() async throws {
        let s = store()
        let air = AirCleanup(vault: Sealed(dir: dir, key: { [key] in key.withLock { $0 } }))
        let item = AirCleanup.Record(key: String(repeating: "a", count: 64), id: "current")
        let malformed = try [
            "unreadable",
            airForObservation(owned: false),
            airForObservation(owned: true, key: String(repeating: "f", count: 63)),
            airForObservation(owned: true, key: String(repeating: "g", count: 64)),
            airForObservation(owned: true, id: " \n"),
        ]
        for value in malformed {
            s.account("airvpn", value)
            await settle()
            let owner = try XCTUnwrap(s.renewalOwner(.airvpn))
            let fact = await s.observeRenewal(owner, air: air) { self.idleRenewal() }
            XCTAssertEqual(fact, .unavailable)
        }
        s.account("airvpn", try airForObservation(owned: true))
        await settle()
        let owner = try XCTUnwrap(s.renewalOwner(.airvpn))
        try await air.add(item)
        await air.release(item)
        let batch = try await air.owed(excluding: [])
        let collision = await s.observeRenewal(owner, air: air) { self.idleRenewal() }
        XCTAssertEqual(collision, .unavailable)
        let claim = try XCTUnwrap(batch.first)
        let started = await air.start(claim)
        XCTAssertTrue(started)
        _ = try await air.complete(claim, removed: false, refused: false)
        let available = await s.observeRenewal(owner, air: air) { self.idleRenewal() }
        XCTAssertEqual(available, .absent)
        let owed = try await air.owed(excluding: [])
        XCTAssertEqual(owed.map(\.item), [item])
        XCTAssertFalse(exists(owner.provider.file))
    }

    func testAirObservationRechecksAccountAfterARead() async throws {
        let item = AirCleanup.Record(key: String(repeating: "a", count: 64), id: "current")
        for change in 0..<3 {
            let reading = AsyncStream<Void>.makeStream()
            let release = DispatchSemaphore(value: 0)
            let armed = Mutex(false)
            let vault = Sealed(dir: dir) { [key] in
                if armed.withLock({ active in defer { active = false }; return active }) {
                    reading.continuation.finish()
                    _ = release.wait(timeout: .now() + .seconds(5))
                }
                return key.withLock { $0 }
            }
            let s = Store(dir: dir, vault: vault, defaults: defaults)
            let air = AirCleanup(vault: vault)
            let blob = try airForObservation(owned: true)
            s.account("airvpn", blob)
            await settle()
            let owner = try XCTUnwrap(s.renewalOwner(.airvpn))
            armed.withLock { $0 = true }
            let read = Task { @MainActor in
                defer { reading.continuation.finish() }
                return await s.observeRenewal(owner, air: air) { self.idleRenewal() }
            }
            for await _ in reading.stream {}
            let competing = await air.reserveRenewal(item)
            XCTAssertNil(competing)
            XCTAssertNil(s.reserveRenewal(owner, expecting: nil, engine: [1]))
            var nextStore: KeyRenewal.Reservation?
            var nextAir: AirCleanup.Claim?
            if change == 0 { read.cancel() }
            if change == 1 {
                s.account("airvpn", blob)
                if let current = s.renewalOwner(.airvpn) {
                    nextStore = s.reserveRenewal(current, expecting: nil, engine: [1])
                }
                XCTAssertNotNil(nextStore)
            }
            if change == 2 {
                _ = try? await air.beginForgetting()
                let resumed = await air.resumeWrites()
                XCTAssertTrue(resumed)
                nextAir = await air.reserveRenewal(item)
                XCTAssertNotNil(nextAir)
            }
            release.signal()
            let result = await read.value
            XCTAssertEqual(result, .superseded)
            if let nextStore {
                if let current = s.renewalOwner(.airvpn) {
                    XCTAssertNil(s.reserveRenewal(current, expecting: nil, engine: [1]))
                } else {
                    XCTFail("Replacement login disappeared")
                }
                s.releaseRenewal(nextStore)
            }
            if let nextAir {
                let stillOwned = await air.ownsRenewal(nextAir)
                XCTAssertTrue(stillOwned)
                await air.releaseRenewal(nextAir)
            }
            await settle()
            let next = await air.reserveRenewal(item)
            let fresh = try XCTUnwrap(next)
            await air.releaseRenewal(fresh)
            let current = try XCTUnwrap(s.renewalOwner(.airvpn))
            let after = await s.observeRenewal(current, air: air) { self.idleRenewal() }
            XCTAssertEqual(after, .absent)
        }
    }

    func testIVPNObservationRechecksAccountAfterABlockedRead() async throws {
        enum Change: String, CaseIterable {
            case cancellation, identicalLogin, otherProviderSave, forgetAll
        }

        for change in Change.allCases {
            let folder = dir.appending(path: change.rawValue)
            let reading = AsyncStream<Bool>.makeStream()
            let release = DispatchSemaphore(value: 0)
            let armed = Mutex(false)
            let timedOut = Mutex(false)
            let vault = Sealed(dir: folder) { [key] in
                if armed.withLock({ active in defer { active = false }; return active }) {
                    reading.continuation.yield(true)
                    if release.wait(timeout: .now() + .seconds(10)) == .timedOut {
                        timedOut.withLock { $0 = true }
                    }
                }
                return key.withLock { $0 }
            }
            let s = Store(dir: folder, vault: vault, defaults: defaults)
            let air = AirCleanup(vault: vault)
            let airSaved = await withCheckedContinuation { saved in
                s.account("airvpn", "other") { saved.resume(returning: $0) }
            }
            let ivpnSaved = await withCheckedContinuation { saved in
                s.account("ivpn", "initial") { saved.resume(returning: $0) }
            }
            XCTAssertTrue(airSaved && ivpnSaved)
            let owner = try XCTUnwrap(s.renewalOwner(.ivpn))
            let stamp = s.setupStamp
            guard case .pending(let note) = await s.renewal(owner, .begin(Data([1])), engineEpoch: { [1, 0, 0] })
            else { return XCTFail("No preparation for \(change)") }
            let evidence = folder.appending(path: owner.provider.file)
            let bytes = try Data(contentsOf: evidence)

            armed.withLock { $0 = true }
            var event = reading.stream.makeAsyncIterator()
            let read = Task { @MainActor in
                defer { reading.continuation.finish() }
                return await s.observeRenewal(owner, expecting: note, air: air) { self.idleRenewal() }
            }
            defer { release.signal() }
            let blocked = await event.next()
            XCTAssertEqual(blocked, true, "Read did not reach the vault for \(change)")
            XCTAssertNil(s.reserveRenewal(owner, expecting: note, engine: [1, 0, 0]))

            switch change {
            case .cancellation:
                read.cancel()
            case .identicalLogin:
                s.account("ivpn", "initial")
                XCTAssertNotEqual(s.renewalOwner(.ivpn), owner)
            case .otherProviderSave:
                // The bytes and IVPN owner stay the same. Only the account file version advances.
                s.account("airvpn", "other")
                XCTAssertEqual(s.renewalOwner(.ivpn), owner)
                XCTAssertEqual(s.setupStamp, stamp)
                XCTAssertFalse(s.unsaved)
            case .forgetAll:
                // Sign-out invalidates the reservation before rotating the stamp or waiting on FileWork.
                s.onStamp = { release.signal() }
                let erased = await s.forgetAll()
                s.onStamp = nil
                XCTAssertTrue(erased)
            }
            release.signal()
            let result = await read.value
            XCTAssertFalse(timedOut.withLock { $0 }, "Read timed out for \(change)")
            XCTAssertEqual(result, .superseded, "\(change)")

            if change == .forgetAll {
                XCTAssertNil(s.renewalOwner(.ivpn))
                XCTAssertFalse(FileManager.default.fileExists(atPath: evidence.path))
            } else {
                await FileWork.shared.drain()
                XCTAssertEqual(try Data(contentsOf: evidence), bytes)
                let current = try XCTUnwrap(s.renewalOwner(.ivpn))
                let next = try XCTUnwrap(s.reserveRenewal(current, expecting: note, engine: [1, 0, 0]))
                s.releaseRenewal(next)
            }
        }
    }

    func testRenewalIntentSurvivesOnlyInItsSealedFile() async throws {
        let s = store()
        s.account("ivpn", "initial")
        await settle()
        let owner = try XCTUnwrap(s.renewalOwner(.ivpn))
        let accountFile = dir.appending(path: "accounts.bin")
        let before = try Data(contentsOf: accountFile)
        let data = Data(UUID().uuidString.utf8)
        let created = await s.renewal(owner, .begin(data))
        guard case .pending(let note) = created else { return XCTFail("missing intent") }
        XCTAssertEqual(note.payload, data)
        XCTAssertEqual(note.phase, .prepared)
        XCTAssertFalse(try Data(contentsOf: dir.appending(path: owner.provider.file)).contains(data))
        XCTAssertEqual(try Data(contentsOf: accountFile), before)
        let again = store()
        XCTAssertEqual(again.accounts, s.accounts)
        let current = try XCTUnwrap(again.renewalOwner(.ivpn))
        let found = await again.renewal(current)
        XCTAssertEqual(found, created)
        let stale = await again.renewal(owner)
        XCTAssertEqual(stale, .unavailable)
        let erased = await again.forgetAll()
        XCTAssertTrue(erased)
        XCTAssertFalse(exists(owner.provider.file))
    }

    func testOnlyTheExpectedRenewalCanAdvanceOrFinish() async throws {
        let s = store()
        s.account("ivpn", "first")
        s.account("airvpn", "second")
        await settle()
        let one = try XCTUnwrap(s.renewalOwner(.ivpn)), two = try XCTUnwrap(s.renewalOwner(.airvpn))
        let a = Data([1]), b = Data([2])
        let start = await s.renewal(one, .begin(a))
        guard case .pending(let original) = start else { return XCTFail("missing intent") }
        let other = await s.renewal(two, .begin(b))
        guard case .pending(let foreign) = other else { return XCTFail("missing second intent") }
        let duplicate = await s.renewal(one, .begin(b))
        XCTAssertEqual(duplicate, .unavailable)
        let wrong = await s.renewal(two, .finish(original))
        XCTAssertEqual(wrong, .unavailable)
        let updated = await s.renewal(one, .advance(original, .requested, b))
        guard case .pending(let sent) = updated else { return XCTFail("could not advance") }
        XCTAssertEqual(sent.id, original.id)
        XCTAssertEqual(sent.payload, b)
        XCTAssertEqual(sent.phase, .requested)
        for action in [KeyRenewal.Change.finish(original), .advance(original, .requested, b), .advance(sent, .prepared, a), .finish(foreign)] {
            let refused = await s.renewal(one, action)
            XCTAssertEqual(refused, .unavailable)
        }
        try readOnly(true)
        let failed = await s.renewal(one, .finish(sent))
        try readOnly(false)
        XCTAssertEqual(failed, .unavailable)
        let saved = await s.renewal(one)
        XCTAssertEqual(saved, updated)
        let done = await s.renewal(one, .finish(sent))
        XCTAssertEqual(done, .missing)
        let next = await s.renewal(one, .begin(a))
        XCTAssertNotEqual(next, start)
        let late = await s.renewal(one, .finish(sent))
        XCTAssertEqual(late, .unavailable)
        let unaffected = await s.renewal(two)
        XCTAssertEqual(unaffected, other)
    }

    func testAirVpnRenewalCannotGoDirectlyFromPreparedToReady() async throws {
        let s = store()
        s.account("airvpn", "initial")
        await settle()
        let owner = try XCTUnwrap(s.renewalOwner(.airvpn))
        guard case .pending(let prepared) = await s.renewal(owner, .begin(Data([1])))
        else { return XCTFail("No preparation") }
        let result = await s.renewal(owner, .ready(prepared, "replacement"))
        XCTAssertEqual(result, .unavailable)
        let saved = await s.renewal(owner)
        XCTAssertEqual(saved, .pending(prepared))
    }

    func testRenewalRequiresADurableAccountAndVerifiedRecord() async throws {
        let s = store()
        s.account("ivpn", "original")
        await settle()
        let start = KeyRenewal.Change.begin(Data([1]))
        let owner = try XCTUnwrap(s.renewalOwner(.ivpn))
        let path = dir.appending(path: owner.provider.file).path
        let vault = Sealed(dir: dir) { [key] in
            FileManager.default.fileExists(atPath: path) ? nil : key.withLock { $0 }
        }
        let locked = Store(dir: dir, vault: vault, defaults: defaults)
        let ticket = try XCTUnwrap(locked.renewalOwner(.ivpn))
        let unverified = await locked.renewal(ticket, start)
        XCTAssertEqual(unverified, .unavailable)
        XCTAssertTrue(exists(owner.provider.file))
        let seen = await s.renewal(owner)
        guard case .pending = seen else { return XCTFail("lost on failed read-back") }
        try Data([0]).write(to: URL(fileURLWithPath: path))
        let damaged = await s.renewal(owner, start)
        XCTAssertEqual(damaged, .unavailable)
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: path)), Data([0]))
        try FileManager.default.removeItem(atPath: path)
        try readOnly(true)
        let refused = await s.renewal(owner, start)
        XCTAssertEqual(refused, .unavailable)
        s.account("ivpn", "unsaved")
        await settle()
        try readOnly(false)
        XCTAssertNil(s.renewalOwner(.ivpn))
        XCTAssertFalse(exists(owner.provider.file))
    }

    func testRenewalSerializesCompetingWriters() async throws {
        let s = store()
        s.account("ivpn", "original")
        await settle()
        let owner = try XCTUnwrap(s.renewalOwner(.ivpn))
        async let left = s.renewal(owner, .begin(Data([1])))
        async let right = s.renewal(owner, .begin(Data([2])))
        let replies = await [left, right]
        let current = await s.renewal(owner)
        guard case .pending(let first) = current else { return XCTFail("no winner") }
        XCTAssertEqual(replies.filter { $0 == .unavailable }.count, 1)
        XCTAssertEqual(replies.filter { $0 == current }.count, 1)
        let request = await s.renewal(owner, .advance(first, .requested, first.payload))
        guard case .pending(let sent) = request else { return XCTFail("missing dispatch") }
        let receipt = await s.renewal(owner, .advance(sent, .observed, Data([3])))
        guard case .pending(let seen) = receipt else { return XCTFail("missing observation") }
        XCTAssertEqual(seen.phase, .observed)
        let replay = await s.renewal(owner, .advance(seen, .requested, first.payload))
        XCTAssertEqual(replay, .unavailable)
        let late = await s.renewal(owner, .finish(sent))
        XCTAssertEqual(late, .unavailable)
        let again = store()
        let fresh = try XCTUnwrap(again.renewalOwner(.ivpn))
        let after = await again.renewal(fresh)
        XCTAssertEqual(after, receipt)
    }

    func testRenewalQueuedBeforeAnIdenticalSignInIsNotAcknowledged() async throws {
        let s = store()
        s.account("airvpn", "same")
        await settle()
        let owner = try XCTUnwrap(s.renewalOwner(.airvpn))
        let release = DispatchSemaphore(value: 0)
        FileWork.shared.submit { release.wait() }
        // The current main-actor task submits the journal write before it yields to the sign-out.
        let replacement = Task { @MainActor in
            s.account("airvpn", nil)
            s.account("airvpn", "same")
            release.signal()
        }
        let result = await s.renewal(owner, .begin(Data([1])))
        await replacement.value
        XCTAssertEqual(result, .unavailable)
        await settle()
        XCTAssertNotEqual(owner, s.renewalOwner(.airvpn))
        let forgotten = await s.forgetAll()
        XCTAssertTrue(forgotten)
        XCTAssertFalse(exists(owner.provider.file))
    }

    func testRenewalRejectsSupersededAccountsAndForget() async throws {
        let s = store()
        s.account("airvpn", "same")
        await settle()
        let old = try XCTUnwrap(s.renewalOwner(.airvpn))
        s.account("airvpn", nil)
        s.account("airvpn", "same")
        let start = KeyRenewal.Change.begin(Data([1]))
        let late = await s.renewal(old, start)
        XCTAssertEqual(late, .unavailable)
        await settle()
        let current = try XCTUnwrap(s.renewalOwner(.airvpn))
        s.account("ivpn", "unrelated")
        await settle()
        let saved = await s.renewal(current, start)
        guard case .pending = saved else { return XCTFail("unrelated account invalidated renewal") }
        s.account("airvpn", "different")
        await settle()
        let replacement = try XCTUnwrap(s.renewalOwner(.airvpn))
        let stale = await s.renewal(replacement, start)
        XCTAssertEqual(stale, .unavailable)
        let gone = await s.forgetAll()
        XCTAssertTrue(gone)
        let after = await s.renewal(replacement, start)
        XCTAssertEqual(after, .unavailable)
        XCTAssertFalse(exists(old.provider.file))
    }

    func testNodeTestRequiresVerifiedExclusiveRecoveryNote() throws {
        let s = store()
        XCTAssertEqual(s.nodeTestNote(), .missing)
        let first = try XCTUnwrap(s.beginNodeTest())
        guard case .recorded = first else { return XCTFail("No recovery token") }
        XCTAssertTrue(defaults.bool(forKey: "tsTestNode"))
        let relaunched = store()
        XCTAssertTrue(relaunched.tsTestNode)
        XCTAssertEqual(relaunched.nodeTestNote(), first)
        XCTAssertNil(relaunched.beginNodeTest())
        XCTAssertFalse(relaunched.clearNodeTest(.legacy))
        XCTAssertTrue(relaunched.clearNodeTest(first))
        XCTAssertTrue(relaunched.clearNodeTest(first))
        XCTAssertFalse(relaunched.tsTestNode)
        let next = try XCTUnwrap(relaunched.beginNodeTest())
        XCTAssertNotEqual(first, next)
        XCTAssertFalse(relaunched.clearNodeTest(first), "a late restore cannot clear another test")
        XCTAssertEqual(relaunched.nodeTestNote(), next)
        relaunched.forgetNodeTest()
        XCTAssertEqual(store().nodeTestNote(), .missing)

        defaults.set(true, forKey: "tsTestNode")
        XCTAssertEqual(s.nodeTestNote(), .legacy)
        XCTAssertNil(s.beginNodeTest())
        XCTAssertTrue(s.clearNodeTest(.legacy))
        let saved = key.withLock { $0 }
        key.withLock { $0 = nil }
        XCTAssertNil(s.beginNodeTest(), "failed write")
        XCTAssertFalse(s.tsTestNode)
        key.withLock { $0 = saved }
        let path = dir.appending(path: "ts-test.bin").path
        let vault = Sealed(dir: dir) { [key] in
            FileManager.default.fileExists(atPath: path) ? nil : key.withLock { $0 }
        }
        let interrupted = Store(dir: dir, vault: vault, defaults: defaults)
        XCTAssertNil(interrupted.beginNodeTest(), "failed verification must prevent a switch")
        XCTAssertTrue(interrupted.tsTestNode)
        XCTAssertEqual(interrupted.nodeTestNote(), .unreadable)
        guard case .recorded = store().nodeTestNote() else { return XCTFail("unverified note was deleted") }
    }

    func testNodeTestRefusesUnsyncedRecoveryNote() throws {
        let durable = Mutex(false)
        let syncCalls = Mutex(0)
        let vault = Sealed(dir: dir, sync: {
            syncCalls.withLock { $0 += 1 }
            return durable.withLock { $0 }
        }, key: { [key] in key.withLock { $0 } })
        let s = Store(dir: dir, vault: vault, defaults: defaults)
        let saved = key.withLock { $0 }
        key.withLock { $0 = nil }
        XCTAssertNil(s.beginNodeTest())
        XCTAssertEqual(syncCalls.withLock { $0 }, 0, "A failed write must never reach the directory sync")
        key.withLock { $0 = saved }

        XCTAssertNil(s.beginNodeTest(), "A readable but unsynced note must not authorize a switch")
        XCTAssertEqual(syncCalls.withLock { $0 }, 2, "Write and confirm both use this store's vault")
        XCTAssertEqual(s.nodeTestNote(), .missing, "The failed attempt releases its own note")

        durable.withLock { $0 = true }
        let note = try XCTUnwrap(s.beginNodeTest())
        XCTAssertEqual(store().nodeTestNote(), note)
    }

    func testUnreadableNodeTestNeverLooksMissing() throws {
        let s = store(), file = dir.appending(path: "ts-test.bin"), fm = FileManager.default
        let note = try XCTUnwrap(s.beginNodeTest())
        defaults.removeObject(forKey: "tsTestNode")
        try Data("invalid".utf8).write(to: file)
        XCTAssertTrue(store().tsTestNode)
        XCTAssertEqual(s.nodeTestNote(), .unreadable)
        XCTAssertNil(s.beginNodeTest())
        XCTAssertFalse(s.clearNodeTest(note))
        XCTAssertTrue(exists("ts-test.bin"))
        defaults.set(true, forKey: "tsTestNode")
        XCTAssertTrue(s.clearNodeTest(.unreadable), "A confirmed restore can retire a damaged regular note")
        XCTAssertFalse(s.tsTestNode)
        XCTAssertEqual(store().nodeTestNote(), .missing)
        let next = try XCTUnwrap(s.beginNodeTest(), "Recovery allows another test")
        XCTAssertFalse(s.clearNodeTest(.unreadable), "An older restore cannot clear a new readable note")
        XCTAssertTrue(s.clearNodeTest(next))

        try fm.createDirectory(at: file, withIntermediateDirectories: false)
        XCTAssertEqual(s.nodeTestNote(), .unreadable)
        XCTAssertFalse(s.clearNodeTest(.unreadable))
        s.forgetNodeTest()
        XCTAssertTrue(exists("ts-test.bin"))
        try fm.removeItem(at: file)
        try fm.createSymbolicLink(at: file, withDestinationURL: dir.appending(path: "absent"))
        XCTAssertEqual(s.nodeTestNote(), .unreadable)
        XCTAssertNil(s.beginNodeTest())
        XCTAssertFalse(s.clearNodeTest(.unreadable))
        s.forgetNodeTest()
        XCTAssertNoThrow(try fm.destinationOfSymbolicLink(atPath: file.path))
    }

    /// Every change of the setup renews its stamp, and tells; a change to nothing leaves it. The stamp survives a relaunch.
    func testEveryChangeRenewsTheSetupStampAndOnlyAChange() {
        let s = store()
        var told = 0
        s.onStamp = { told += 1 }
        let first = s.setupStamp
        XCTAssertTrue(SetupStamp.valid(first))
        XCTAssertEqual(s.setupStamp, first)
        s.update { $0.prefs.killSwitch.toggle() }
        let second = s.setupStamp
        XCTAssertNotEqual(second, first)
        XCTAssertEqual(told, 1)
        s.update { _ in }
        XCTAssertEqual(s.setupStamp, second)
        XCTAssertEqual(told, 1)
        s.renewStamp()
        XCTAssertNotEqual(s.setupStamp, second)
        XCTAssertEqual(told, 2)
        XCTAssertEqual(store().setupStamp, s.setupStamp)
    }

    func testBrowserSetupKeyRemovalInvalidatesThePreviousSetupStamp() async {
        let s = store()
        s.update {
            $0.home.tailscale = true
            $0.home.tsAuthKey = "fixture-pending-key"
        }
        let prior = s.setupStamp
        var noted: String?
        s.onStamp = { [weak s] in noted = s?.setupStamp }
        XCTAssertEqual(SetupStamp.unattended(sealed: prior, fallbackCopy: false,
                                             noted: .stamp(prior), hasFallback: false), .sealed)

        s.update { TailscaleBrowserSetup.prepare(in: &$0) }
        XCTAssertTrue(s.setup.home.tailscale)
        XCTAssertNil(s.setup.home.tsAuthKey)
        XCTAssertNotEqual(s.setupStamp, prior)
        XCTAssertEqual(noted, s.setupStamp)
        XCTAssertEqual(SetupStamp.unattended(sealed: prior, fallbackCopy: false,
                                             noted: .stamp(s.setupStamp), hasFallback: false), .refused)
        await settle()
        let reopened = store()
        XCTAssertNil(reopened.setup.home.tsAuthKey)
        XCTAssertEqual(reopened.setupStamp, s.setupStamp)
    }

    /// A domain on offer is withdrawn alone: the domain accepted before stays.
    func testWithdrawingAnOfferKeepsTheAcceptedDomain() {
        let s = store()
        s.update { $0.home.tailscale = true; $0.home.tsControlUrl = "https://hs.example"; $0.home.tsSuffix = "corp.example" }
        s.tsSuffix = "corp.example"
        XCTAssertEqual(s.setup.home.tsSuffix, "corp.example")
        s.update { $0.home.tsSuffix = nil }
        s.tsSuffix = "other.example"
        XCTAssertEqual(s.tsSuffixOffered, "other.example")
        s.update { $0.home.tsSuffix = "corp.example" }
        s.withdrawTsOffer()
        XCTAssertNil(s.tsSuffixOffered)
        XCTAssertEqual(s.setup.home.tsSuffix, "corp.example")
    }

    func testSealedTempsSweptAtLaunchAndForget() async throws {
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let temp = ".accounts.bin.\(UUID().uuidString).tmp"
        let fresh = ".setup.bin.\(UUID().uuidString).tmp"
        let unrelated = ".accounts.bin.not-a-uuid.tmp"
        // Left by a write that never finished: old enough that nothing is still writing it.
        func leftover(_ name: String) throws {
            let url = dir.appending(path: name)
            try Data("secret".utf8).write(to: url)
            try FileManager.default.setAttributes([.modificationDate: Date(timeIntervalSinceNow: -120)], ofItemAtPath: url.path)
        }
        try leftover(temp); try leftover(unrelated)
        try Data("writing".utf8).write(to: dir.appending(path: fresh))
        let s = store()
        XCTAssertFalse(exists(temp)); XCTAssertTrue(exists(unrelated))
        // A write still under way keeps its file.
        XCTAssertTrue(exists(fresh))
        try FileManager.default.removeItem(at: dir.appending(path: fresh))
        try leftover(temp)
        let forgotten = await s.forgetAll()
        XCTAssertTrue(forgotten); XCTAssertFalse(exists(temp)); XCTAssertTrue(exists(unrelated))
    }

    func testFailedLinkRewriteDeletesCacheAndRetries() async throws {
        let s = await signedIn()
        key.withLock { $0 = nil }
        s.account("mullvad", nil)
        await settle()
        XCTAssertFalse(exists("links.bin"))
        XCTAssertTrue(defaults.bool(forKey: "linksCleanupPending"))
        key.withLock { $0 = SymmetricKey(size: .bits256) }
        s.retrySave()
        await settle()
        XCTAssertFalse(defaults.bool(forKey: "linksCleanupPending"))
        let links = await s.lastLinks()
        XCTAssertTrue(links.isEmpty)
    }

    func testFailedLinkDeletionIsRetriedAtLaunch() async throws {
        let s = await signedIn()
        try readOnly(true)
        s.account("mullvad", nil)
        await settle()
        XCTAssertTrue(exists("links.bin"))
        let locked = store()
        let hidden = await locked.lastLinks()
        XCTAssertTrue(hidden.isEmpty)
        XCTAssertTrue(defaults.bool(forKey: "linksCleanupPending"))
        try readOnly(false)
        let reopened = store()
        XCTAssertFalse(exists("links.bin"))
        XCTAssertFalse(defaults.bool(forKey: "linksCleanupPending"))
        let links = await reopened.lastLinks()
        XCTAssertTrue(links.isEmpty)
    }

    /// A later build's tunnel kind leaves the other records readable, and the next merge keeps those readable records.
    func testOneUnreadableCachedTunnelLeavesTheOthersReadable() async throws {
        let good = try JSONSerialization.jsonObject(with: try JSONEncoder().encode(cached["mullvad|x|"]!))
        let future: [String: Any] = ["hy2": ["_0": ["name": "se2", "host": "se2", "ip": "5.6.7.8", "publicKey": "k", "load": 0]]]
        let stale = LinkPicker.cacheKey(Route(id: "old", loc: Location(provider: "mullvad", countryCode: "SE")), account: "B")
        var records = ["mullvad|x|": good, "mullvad|y|": future]
        let vault = Sealed(dir: dir, key: { [key] in key.withLock { $0 } })
        XCTAssertTrue(vault.write("links.bin", try JSONSerialization.data(withJSONObject: records)))
        let s = store()
        s.account("mullvad", "A")
        let links = await s.lastLinks()
        XCTAssertEqual(links, cached)
        records[stale] = good
        XCTAssertTrue(vault.write("links.bin", try JSONSerialization.data(withJSONObject: records)))
        s.rememberLinks(["mullvad|w|": cached["mullvad|x|"]!])
        await settle()
        let sealed = try XCTUnwrap(vault.read("links.bin"))
        let kept = try JSONSerialization.jsonObject(with: sealed) as? [String: Any]
        XCTAssertEqual(kept.map { Set($0.keys) } ?? [], ["mullvad|x|", "mullvad|w|"])
        let again = await s.lastLinks()
        XCTAssertEqual(again, ["mullvad|x|": cached["mullvad|x|"]!, "mullvad|w|": cached["mullvad|x|"]!])
    }

    func testShadowsocksHopRoundTripsInLinksBin() async throws {
        // The 1.4.2 WireGuard cache schema, from v1.4.2-261130160820.
        struct Link142: Decodable {
            struct WireGuard: Decodable {
                struct Peer: Decodable {
                    let name, privateKey, publicKey, endpoint: String
                    let address, allowedIps: [String]
                    let dns: [String]?
                    let mtu: Int?
                    let presharedKey, hopEntry: String?
                    let keepalive, hopPort: Int?
                }
                let _0: Server
                let _1: Peer
                let ports: [Int]?
                let entries: [String]?
            }
            let wg: WireGuard
        }

        let hop: [String: Any] = ["server": "5.6.7.8", "port": 8388, "method": "aes-256-gcm", "password": "test-password"]
        let cacheKey = LinkPicker.cacheKey(Route(id: "m", loc: Location(provider: "mullvad", countryCode: "SE")), account: "A")
        let ivpnKey = LinkPicker.cacheKey(Route(id: "i", loc: Location(provider: "ivpn", countryCode: "CH")), account: "B")
        let oldRecord = Data(#"""
        {"wg":{"_0":{"name":"ch1","host":"ch1","ip":"149.22.83.102","publicKey":"k","load":0,"city":"","country":"Switzerland"},
               "_1":{"name":"ch1","privateKey":"p","publicKey":"k","endpoint":"149.22.83.102:2049",
                     "address":["10.0.0.2/32"],"allowedIps":["0.0.0.0/0"],"dns":[],"mtu":1280,
                     "disguise":{"vmess":{"server":"149.22.83.99","port":80,"uuid":"27de860d-5601-412d-8b71-baa048a94b98"},"wgPort":15351}},
               "ports":[2049],"entries":[]}}
        """#.utf8)
        let plain = try XCTUnwrap(cached["mullvad|x|"])
        let encoded = try JSONEncoder().encode(plain)
        var record = try XCTUnwrap(JSONSerialization.jsonObject(with: encoded) as? [String: Any])
        var wg = try XCTUnwrap(record["wg"] as? [String: Any])
        var peer = try XCTUnwrap(wg["_1"] as? [String: Any])
        peer["ss"] = hop
        wg["_1"] = peer
        record["wg"] = wg
        let link = try JSONDecoder().decode(Link.self, from: JSONSerialization.data(withJSONObject: record))
        let legacy = try JSONDecoder().decode(Link.self, from: oldRecord)

        let s = store()
        s.account("mullvad", "A")
        s.account("ivpn", "B")
        let vault = Sealed(dir: dir, key: { [key] in key.withLock { $0 } })
        let oldCache = [ivpnKey: try JSONSerialization.jsonObject(with: oldRecord)]
        XCTAssertTrue(vault.write("links.bin", try JSONSerialization.data(withJSONObject: oldCache)))
        s.rememberLinks([cacheKey: link], from: ["mullvad": "A"])
        await settle()
        let reopened = await store().lastLinks()
        XCTAssertEqual(reopened, [cacheKey: link, ivpnKey: legacy])
        guard case .wg(_, let restored, _, _)? = reopened[cacheKey],
              case .wg(_, let ivpn, _, _)? = reopened[ivpnKey] else { return XCTFail("missing cache records") }
        XCTAssertEqual(restored.ss, SsHop(server: "5.6.7.8", port: 8388, method: "aes-256-gcm", password: "test-password"))
        XCTAssertNil(restored.disguise)
        XCTAssertNil(ivpn.ss)
        XCTAssertEqual(ivpn.disguise?.wgPort, 15351)
        XCTAssertNil(ivpn.vmess, "offered V2Ray metadata is distinct from an installed hop")
        let bytes = try XCTUnwrap(vault.read("links.bin"))
        let records = try XCTUnwrap(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
        let saved = try XCTUnwrap(records[cacheKey] as? [String: [String: Any]])
        let savedPeer = try XCTUnwrap(saved["wg"]?["_1"] as? [String: Any])
        XCTAssertEqual(savedPeer["ss"] as? NSDictionary, hop as NSDictionary)
        let savedLegacy = try XCTUnwrap(records[ivpnKey] as? [String: [String: Any]])
        let savedIvpnPeer = try XCTUnwrap(savedLegacy["wg"]?["_1"] as? [String: Any])
        XCTAssertNil(savedIvpnPeer["ss"])
        let olderReader = try JSONDecoder().decode([String: Link142].self, from: bytes)
        XCTAssertEqual(olderReader[cacheKey]?.wg._1.endpoint, restored.endpoint)
        XCTAssertEqual(olderReader[ivpnKey]?.wg._1.endpoint, ivpn.endpoint)
    }

    func testLinkMergeDropsNonObjectsForTheOlderDictionaryDecoder() async throws {
        let link = try XCTUnwrap(cached["mullvad|x|"])
        let record = try JSONSerialization.jsonObject(with: JSONEncoder().encode(link))
        let saved: [String: Any] = ["mullvad|x|": record, "mullvad|bad|": "damaged", "mullvad|null|": NSNull(),
                                    "mullvad|array|": [record]]
        let vault = Sealed(dir: dir, key: { [key] in key.withLock { $0 } })
        XCTAssertTrue(vault.write("links.bin", try JSONSerialization.data(withJSONObject: saved)))
        let s = store()
        s.account("mullvad", "A")
        s.rememberLinks(["mullvad|fresh|": link])
        await settle()
        let data = try XCTUnwrap(vault.read("links.bin"))
        XCTAssertEqual(try JSONDecoder().decode([String: Link].self, from: data), ["mullvad|x|": link, "mullvad|fresh|": link])
    }

    func testLinkMergeDropsUnreadableObjectsForTheOlderDictionaryDecoder() async throws {
        let link = try XCTUnwrap(cached["mullvad|x|"])
        let record = try JSONSerialization.jsonObject(with: JSONEncoder().encode(link))
        let saved: [String: Any] = ["mullvad|x|": record, "mullvad|bad|": ["wg": ["_0": 42]]]
        let vault = Sealed(dir: dir, key: { [key] in key.withLock { $0 } })
        XCTAssertTrue(vault.write("links.bin", try JSONSerialization.data(withJSONObject: saved)))
        let s = store()
        s.account("mullvad", "A")
        let before = await s.lastLinks()
        XCTAssertEqual(before, cached)
        s.rememberLinks(["mullvad|fresh|": link])
        await settle()
        let data = try XCTUnwrap(vault.read("links.bin"))
        XCTAssertEqual(try JSONDecoder().decode([String: Link].self, from: data), ["mullvad|x|": link, "mullvad|fresh|": link])
    }

    func testFirstPauseReadAfterRebootPersistsRebasedDeadline() throws {
        let s = store()
        let since = Date().addingTimeInterval(3600)
        let until = since.addingTimeInterval(600)
        let oldBoot = "previous boot"
        s.pause = (until, since, 42, oldBoot)
        let before = Double(clock_gettime_nsec_np(CLOCK_MONOTONIC)) / 1_000_000_000
        let rebased = try XCTUnwrap(s.pause)
        let after = Double(clock_gettime_nsec_np(CLOCK_MONOTONIC)) / 1_000_000_000
        let boot = try XCTUnwrap(rebased.boot)
        let uptime = try XCTUnwrap(rebased.uptime)
        XCTAssertNotEqual(boot, oldBoot)
        XCTAssertGreaterThanOrEqual(uptime, before + 600)
        XCTAssertLessThanOrEqual(uptime, after + 600)
        let written = defaults.dictionary(forKey: "pause")
        XCTAssertEqual(written?["boot"] as? String, boot)
        XCTAssertEqual(written?["uptime"] as? TimeInterval, uptime)
        let relaunched = try XCTUnwrap(store().pause)
        XCTAssertEqual(relaunched.boot, boot)
        XCTAssertEqual(relaunched.uptime, uptime)
        XCTAssertEqual(relaunched.until, until)
        XCTAssertEqual(relaunched.since, since)
    }

    /// A tunnel kept for an account that is no longer signed in can never be read again: the next write drops it, and
    /// the record of the account that is signed in stays.
    func testARecordOfAnAccountNoLongerSignedInIsDroppedOnTheNextWrite() async throws {
        let s = store()
        s.account("mullvad", "A")
        let r = Route(id: "main", loc: Location(provider: "mullvad"))
        let old = [LinkPicker.cacheKey(r, account: "A"): cached["mullvad|x|"]!]
        s.rememberLinks(old)
        await settle()
        let before = await s.lastLinks()
        XCTAssertEqual(before, old)
        s.account("mullvad", "B")
        let fresh = [LinkPicker.cacheKey(r, account: "B"): cached["mullvad|x|"]!]
        s.rememberLinks(fresh)
        await settle()
        let after = await s.lastLinks()
        XCTAssertEqual(after, fresh)
    }

    func testCountryCacheReadsOldFormatAndPersistsPublication() async throws {
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let old = Data(#"{"provider":"proton","countries":[]}"#.utf8)
        let sealedWithTheStoresKey = Sealed(dir: dir, key: { [key] in key.withLock { $0 } })
        XCTAssertTrue(sealedWithTheStoresKey.write("countries-proton.bin", old))
        let s = store()
        XCTAssertEqual(s.countries("proton"), [])
        XCTAssertNil(s.catalogDate("proton"))
        s.countries("proton", [], published: 1_785_990_858)
        await settle()
        let reopened = store()
        XCTAssertEqual(reopened.countries("proton"), [])
        XCTAssertEqual(reopened.catalogDate("proton"), 1_785_990_858)
    }

    func testARestoreThatChangesMullvadsOptionsDropsItsCountryList() async {
        func options(_ values: [String: String]) -> Setup { var s = Setup(); s.opts["mullvad"] = values; return s }
        XCTAssertFalse(Mullvad.countriesChanged(Setup(), options(["owned": "off", "disguise": "off", "protect": "on"])))
        for changed in [options(["owned": "on"]), options(["disguise": "shadowsocks"])] {
            XCTAssertTrue(Mullvad.countriesChanged(Setup(), changed))
            XCTAssertTrue(Mullvad.countriesChanged(changed, Setup()))
        }
        let s = store()
        s.countries("mullvad", [Country(id: 1, name: "Sweden", code: "SE", serverCount: 1, cities: [])], published: 5)
        s.forgetCountries("mullvad")
        await settle()
        XCTAssertEqual(s.countries("mullvad"), [])
        XCTAssertFalse(s.countriesFresh("mullvad"))
    }

    /// A plain file another process planted is never read as the list; the list is fetched again instead.
    func testAPlantedCountryListIsNotOffered() async throws {
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let planted = Data(#"{"countries":[{"id":"1","name":"Netherlands","code":"NL","cities":[],"serverCount":1}],"published":1}"#.utf8)
        try planted.write(to: dir.appending(path: "countries-nord.json"))
        try planted.write(to: dir.appending(path: "countries-nord.bin"))
        let s = store()
        XCTAssertEqual(s.countries("nord"), [])
        XCTAssertNil(s.catalogDate("nord"))
        s.countries("nord", [])
        await settle()
        XCTAssertFalse(FileManager.default.fileExists(atPath: dir.appending(path: "countries-nord.json").path))
        XCTAssertEqual(store().countries("nord"), [])
        // Sealed with the right key but for another provider: not this one's list.
        let vault = Sealed(dir: dir, key: { [key] in key.withLock { $0 } })
        XCTAssertTrue(vault.write("countries-proton.bin", Data(#"{"provider":"nord","countries":[],"published":5}"#.utf8)))
        XCTAssertNil(store().catalogDate("proton"))
        XCTAssertTrue(vault.write("countries-proton.bin", Data(#"{"provider":"proton","countries":[],"published":5}"#.utf8)))
        XCTAssertEqual(store().catalogDate("proton"), 5)
    }

    func testPendingProfileSwitchSurvivesSealedStoreRelaunch() async {
        let s = store()
        let pending = ProfileSwitch(id: UUID(), target: "Trip", from: "Home", when: Date(timeIntervalSince1970: 123),
            switched: Profile(name: "Trip", defaultRoute: DIRECT, apps: [:]))
        s.update { setup in
            setup.saveAs("Home")
            setup.defaultRoute = DIRECT
            setup.saveAs("Trip")
            setup.pendingSwitch = pending
        }
        await settle()
        let reopened = store()
        XCTAssertEqual(reopened.setup.pendingSwitch, pending)
        XCTAssertEqual(pending.decide(current: reopened.setup, running: reopened.setup, refused: nil, standIn: .none, stopped: false), .applied)
        reopened.update { $0.pendingSwitch = nil }
        await settle()
        XCTAssertNil(store().setup.pendingSwitch)
    }

    // MARK: Networks that switch profile by themselves

    private func remembered() -> NetworkRules {
        var r = NetworkRules()
        r.remember("mark-home", name: "Home network", profile: "Home", now: Date(timeIntervalSince1970: 1_800_000_000))
        r.elsewhere = "Travel"
        return r
    }

    func testRememberedNetworksAreSealedInTheirOwnFileAndForgotten() async throws {
        let s = store()
        let rules = remembered()
        s.updateNetworks { $0 = rules }
        await settle()
        XCTAssertTrue(exists("networks.bin"))
        let bytes = try Data(contentsOf: dir.appending(path: "networks.bin"))
        XCTAssertNil(bytes.range(of: Data("Home network".utf8)))
        XCTAssertNil(bytes.range(of: Data(rules.salt.utf8)))
        // Apart from the setup: neither changes the other.
        XCTAssertEqual(s.setup, Setup())
        XCTAssertFalse(exists("setup.bin"))
        let relaunched = store()
        XCTAssertEqual(relaunched.networks, rules)
        // Sign Out of Everything takes them, from memory and disk.
        XCTAssertTrue(Store.credentialFiles.contains("networks.bin"))
        let forgotten = await relaunched.forgetAll()
        XCTAssertTrue(forgotten)
        XCTAssertTrue(relaunched.networks.known.isEmpty)
        XCTAssertNotEqual(relaunched.networks.salt, rules.salt)
        XCTAssertFalse(exists("networks.bin"))
        XCTAssertTrue(store().networks.known.isEmpty)
    }

    func testMissingOrUnreadableNetworksAreNoRulesWithAFreshSalt() async throws {
        let first = store(), second = store()
        XCTAssertTrue(first.networks.known.isEmpty && first.networks.elsewhere == nil)
        XCTAssertFalse(first.networks.salt.isEmpty)
        XCTAssertNotEqual(first.networks.salt, second.networks.salt, "nothing saved: a salt of its own each time")
        // Sealed with the store's key, but not rules: none, and the file is kept as ".bad" before it is written over.
        let vault = Sealed(dir: dir, key: { [key] in key.withLock { $0 } })
        XCTAssertTrue(vault.write("networks.bin", Data("[1, 2]".utf8)))
        let s = store()
        XCTAssertTrue(s.networks.known.isEmpty)
        XCTAssertTrue(exists("networks.bin.bad"))
        s.updateNetworks { $0.elsewhere = "Travel" }
        await settle()
        XCTAssertEqual(store().networks.elsewhere, "Travel")
        // Not sealed at all (planted): never read.
        try Data(#"{"salt":"x","known":[],"elsewhere":"Planted"}"#.utf8).write(to: dir.appending(path: "networks.bin"))
        XCTAssertNil(store().networks.elsewhere)
    }

    func testHeldNetworksAreNeverWrittenOverAndComeBackOnceTheKeyAnswers() async throws {
        let s = store()
        let rules = remembered()
        s.updateNetworks { $0 = rules }
        await settle()
        let savedKey = key.withLock { $0 }
        key.withLock { $0 = nil }
        let locked = store()
        XCTAssertTrue(locked.networks.known.isEmpty, "a stand-in while the keychain won't answer")
        locked.updateNetworks { $0.elsewhere = nil }
        await settle()
        key.withLock { $0 = savedKey }
        XCTAssertEqual(store().networks, rules, "the real file was not written over")
        // The next change, once the key answers, applies to the real rules.
        locked.updateNetworks { $0.forget(network: "mark-home") }
        XCTAssertEqual(locked.networks.salt, rules.salt)
        XCTAssertEqual(locked.networks.elsewhere, "Travel")
        XCTAssertTrue(locked.networks.known.isEmpty)
        await settle()
        XCTAssertEqual(store().networks.elsewhere, "Travel")
        XCTAssertTrue(store().networks.known.isEmpty)
    }

    func testTermsAcceptanceDoesNotChangeExistingDisclosureOrSetup() {
        defaults.set(true, forKey: "disclosed")
        let old = store()
        XCTAssertTrue(old.disclosed)
        XCTAssertFalse(old.termsAccepted)
        XCTAssertFalse(old.tourPending)
        let setup = old.setup
        old.termsAccepted = true
        let reopened = store()
        XCTAssertTrue(reopened.disclosed)
        XCTAssertTrue(reopened.termsAccepted)
        XCTAssertEqual(reopened.setup, setup)
        reopened.tourPending = true
        XCTAssertTrue(store().tourPending)
    }
    func testSafetySnoozeSchedulePersists() {
        let s = store()
        let now = Date(timeIntervalSince1970: 1_000_000)
        for (i, days) in [3, 7, 14, 14].enumerated() {
            s.snoozeSafety(now: now)
            let reopened = store()
            XCTAssertEqual(reopened.safetySnoozes, i + 1)
            XCTAssertEqual(reopened.safetyUntil, now.addingTimeInterval(Double(days) * 86400))
        }
        s.safetyNever = true
        s.safetyConnected = true
        XCTAssertTrue(store().safetyNever)
        XCTAssertTrue(store().safetyConnected)
    }
    func testSafetyNoticeRequiresKnownUnprotectedProfileAndFirstConnection() {
        let now = Date(timeIntervalSince1970: 1_000_000)
        func due(_ connected: Bool = true, _ never: Bool = false, _ until: Date = .distantPast,
                 _ demand: Bool? = false, _ kill: Bool? = false) -> Bool {
            Store.safetyDue(connected: connected, never: never, until: until, now: now, onDemand: demand, killSwitch: kill)
        }
        XCTAssertTrue(due())
        XCTAssertFalse(due(false))
        XCTAssertFalse(due(true, true))
        XCTAssertFalse(due(true, false, now.addingTimeInterval(1)))
        XCTAssertFalse(due(true, false, .distantPast, true))
        XCTAssertFalse(due(true, false, .distantPast, false, true))
        XCTAssertFalse(due(true, false, .distantPast, nil))
        XCTAssertFalse(due(true, false, .distantPast, false, nil))
    }
    private func readOnly(_ on: Bool) throws { try FileManager.default.setAttributes([.posixPermissions: on ? 0o500 : 0o700], ofItemAtPath: dir.path) }

    private let cached = ["mullvad|x|": Link.wg(Server(name: "se1", host: "se1", ip: "1.2.3.4", publicKey: "k", load: 0),
                                                WgPeer(name: "se1", privateKey: "p", address: ["10.0.0.2/32"], publicKey: "k", endpoint: "1.2.3.4:51820", allowedIps: ["0.0.0.0/0"]))]

    /// A signed-in store on disk: accounts, setup and cached tunnels, plus every other credential file.
    private func signedIn() async -> Store {
        let s = store()
        s.account("mullvad", "A")
        s.update { $0.routes = [Route(id: "main", loc: Location(provider: "mullvad"))]; $0.defaultRoute = "main" }
        s.rememberLinks(cached)
        await settle()
        let links = await s.lastLinks()
        XCTAssertEqual(links, cached)
        for name in Store.credentialFiles where !exists(name) { FileManager.default.createFile(atPath: dir.appending(path: name).path, contents: Data("x".utf8)) }
        return s
    }

    func testSignOutOfEverythingDeletesEveryCredentialFile() async throws {
        let s = await signedIn()
        XCTAssertTrue(Store.credentialFiles.contains("running.bin"))
        XCTAssertTrue(Store.credentialFiles.allSatisfy(exists))
        let gone = await s.forgetAll()
        XCTAssertTrue(gone)
        XCTAssertTrue(Store.credentialFiles.allSatisfy { !exists($0) })
        XCTAssertTrue(s.accounts.isEmpty)
        XCTAssertNil(defaults.object(forKey: "forgetAllPending"))
        XCTAssertTrue(store().accounts.isEmpty)
    }

    func testADeletionThatFailedIsFinishedAtLaunchAndNothingIsReadBackMeanwhile() async throws {
        let s = await signedIn()
        try readOnly(true)
        let gone = await s.forgetAll()
        XCTAssertFalse(gone)
        XCTAssertEqual(Set(defaults.stringArray(forKey: "forgetAllPending") ?? []), Set(Store.credentialFiles))
        // Still undeletable at the next launch: the old accounts and tunnels are there and readable, but never read,
        // held or merged back.
        let stuck = store()
        XCTAssertTrue(stuck.accounts.isEmpty)
        XCTAssertEqual(stuck.setup, Setup())
        XCTAssertFalse(stuck.isHeld)
        let old = await stuck.lastLinks()
        XCTAssertTrue(old.isEmpty)
        // Nor held while the keychain is locked.
        let real = key.withLock { $0 }
        key.withLock { $0 = nil }
        XCTAssertFalse(store().isHeld)
        key.withLock { $0 = real }
        // Deletable again: the launch finishes the job.
        try readOnly(false)
        let later = store()
        XCTAssertTrue(later.accounts.isEmpty)
        XCTAssertTrue(Store.credentialFiles.allSatisfy { !exists($0) })
        XCTAssertNil(defaults.object(forKey: "forgetAllPending"))
    }

    /// A sign-in after a deletion that failed writes new files: the next launch keeps them, and deletes only the rest.
    func testFilesWrittenAfterAFailedDeletionAreKept() async throws {
        let s = await signedIn()
        try readOnly(true)
        _ = await s.forgetAll()
        try readOnly(false)
        s.account("mullvad", "B")
        // A new tunnel cached for the new sign-in: the old cache isn't merged into it.
        let fresh = ["mullvad|y|": cached["mullvad|x|"]!]
        s.rememberLinks(fresh)
        await settle()
        XCTAssertFalse((defaults.stringArray(forKey: "forgetAllPending") ?? []).contains("accounts.bin"))
        XCTAssertFalse((defaults.stringArray(forKey: "forgetAllPending") ?? []).contains("links.bin"))
        XCTAssertTrue((defaults.stringArray(forKey: "forgetAllPending") ?? []).contains("setup.bin"))
        let next = store()
        let links = await next.lastLinks()
        XCTAssertEqual(links, fresh)
        XCTAssertEqual(next.accounts, ["mullvad": "B"])
        XCTAssertEqual(next.setup, Setup())
        XCTAssertTrue(exists("links.bin"))
        XCTAssertFalse(exists("running.bin"))
    }

    /// The running tunnel's record, written outside the store, follows the same rule: never read back while it awaits
    /// deletion; kept at the next launch once written again.
    func testARunningRecordWrittenAfterAFailedDeletionIsKept() async throws {
        let s = await signedIn()
        let key = key
        let vault = Sealed(dir: dir, key: { key.withLock { $0 } })
        let state = Running.State(setup: Setup(routes: [Route(id: "main", loc: Location(provider: "mullvad"))], defaultRoute: "main"), links: cached)
        try FileManager.default.removeItem(at: dir.appending(path: "running.bin"))
        Running.save(state, store: s, vault: vault)
        await settle()
        let before = await Running.load(store: s, vault: vault)
        XCTAssertEqual(before?.links, cached)
        try readOnly(true)
        _ = await s.forgetAll()
        XCTAssertTrue(s.awaitsDeletion("running.bin"))
        let pending = await Running.load(store: s, vault: vault)
        XCTAssertNil(pending)
        try readOnly(false)
        Running.save(state, store: s, vault: vault)
        await settle()
        XCTAssertFalse(s.awaitsDeletion("running.bin"))
        let next = store()
        let after = await Running.load(store: next, vault: vault)
        XCTAssertEqual(after?.links, cached)
        // A write from before the sign-out doesn't count.
        let early = s.writing("links.bin")
        FileManager.default.createFile(atPath: dir.appending(path: "links.bin").path, contents: Data("x".utf8))
        try readOnly(true)
        _ = await s.forgetAll()
        early(true)
        await settle()
        XCTAssertTrue(s.awaitsDeletion("links.bin"))
    }

    /// The record of what the extension sealed holds credentials too: Sign Out of Everything deletes it, it is never
    /// read back while that deletion is pending, and one written since is kept.
    func testTheSealedRecordIsACredentialFile() async throws {
        let s = await signedIn()
        let key = key
        let vault = Sealed(dir: dir, key: { key.withLock { $0 } })
        let setup = Setup(routes: [Route(id: "main", loc: Location(provider: "mullvad"))], defaultRoute: "main")
        try FileManager.default.removeItem(at: dir.appending(path: "sealed.bin"))
        Running.sealed(setup, store: s, vault: vault)
        await settle()
        let before = await Running.sealed(store: s, vault: vault)
        XCTAssertEqual(before, setup)
        let forgotten = await s.forgetAll()
        XCTAssertTrue(forgotten)
        XCTAssertFalse(exists("sealed.bin"))
        try readOnly(false)
        Running.sealed(setup, store: s, vault: vault)
        await settle()
        try readOnly(true)
        _ = await s.forgetAll()
        XCTAssertTrue(exists("sealed.bin"))
        XCTAssertTrue(s.awaitsDeletion("sealed.bin"))
        let pending = await Running.sealed(store: s, vault: vault)
        XCTAssertNil(pending)
        try readOnly(false)
        let unsealed = await Running.unsealed(store: s, vault: vault)
        XCTAssertTrue(unsealed)
        XCTAssertFalse(exists("sealed.bin"))
        await settle()
        XCTAssertFalse(s.awaitsDeletion("sealed.bin"))
        Running.sealed(setup, store: s, vault: vault)
        await settle()
        XCTAssertFalse(s.awaitsDeletion("sealed.bin"))
        let after = await Running.sealed(store: store(), vault: vault)
        XCTAssertEqual(after, setup)
    }

    /// The build that sealed this user's copy is known only while the record of that copy is (`Lifecycle.reseal`), and each
    /// launch notes its build, giving the one before.
    func testTheBuildMarkersFollowTheSealedRecord() async throws {
        let s = store()
        let key = key
        let vault = Sealed(dir: dir, key: { key.withLock { $0 } })
        let setup = Setup(routes: [Route(id: "main", loc: Location(provider: "mullvad"))], defaultRoute: "main")
        let none = await Running.sealedBy(store: s, vault: vault)
        XCTAssertNil(none)
        Running.sealed(setup, store: s, vault: vault, build: "7")
        await settle()
        let seven = await Running.sealedBy(store: s, vault: vault)
        XCTAssertEqual(seven, "7")
        // A copy no longer known (a seal that failed, a drop) and one about to be replaced take the marker with them.
        Running.sealed(nil, store: s, vault: vault, build: "8")
        await settle()
        let dropped = await Running.sealedBy(store: s, vault: vault)
        XCTAssertNil(dropped)
        Running.sealed(setup, store: s, vault: vault, build: "8")
        await settle()
        _ = await Running.unsealed(store: s, vault: vault)
        let unsealed = await Running.sealedBy(store: s, vault: vault)
        XCTAssertNil(unsealed)
        // A marker without its record says nothing.
        Running.sealed(setup, store: s, vault: vault, build: "8")
        await settle()
        try FileManager.default.removeItem(at: dir.appending(path: "sealed.bin"))
        let orphan = await Running.sealedBy(store: s, vault: vault)
        XCTAssertNil(orphan)
        let first = await Running.launched("7", vault: vault)
        XCTAssertNil(first)
        let second = await Running.launched("8", vault: vault)
        XCTAssertEqual(second, "7")
        let third = await Running.launched("8", vault: vault)
        XCTAssertEqual(third, "8")
        // A launch that can't be noted, or a note that can't be read, is never taken for a first launch.
        try readOnly(true)
        let unnoted = await Running.launched("9", vault: vault)
        XCTAssertEqual(unnoted, "9")
        try readOnly(false)
        let after = await Running.launched("9", vault: vault)
        XCTAssertEqual(after, "8")
        try FileManager.default.removeItem(at: dir.appending(path: "launched-build"))
        try FileManager.default.createDirectory(at: dir.appending(path: "launched-build"), withIntermediateDirectories: false)
        let unreadable = await Running.launched("10", vault: vault)
        XCTAssertEqual(unreadable, "10")
    }

    /// An owed drop keeps the sealing it named, so a retry never drops a copy sealed since; a new sign-out of that provider
    /// names its copy afresh. The list an older version wrote reads as owed drops not named yet.
    func testAnOwedDropKeepsTheSealingItNamed() async throws {
        let key = key
        let vault = Sealed(dir: dir, key: { key.withLock { $0 } })
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try JSONEncoder().encode(["mullvad", ""]).write(to: dir.appending(path: "forget-sealed.json"))
        let old = await Running.owed(vault: vault)
        XCTAssertEqual(old, ["mullvad": "", "": ""])
        Running.owe("mullvad", named: "A", vault: vault)
        // Only a drop still owed is named.
        Running.owe("ivpn", named: "B", vault: vault)
        let named = await Running.owed(vault: vault)
        XCTAssertEqual(named, ["mullvad": "A", "": ""])
        Running.owe("mullvad", true, vault: vault)
        let again = await Running.owed(vault: vault)
        XCTAssertEqual(again, ["mullvad": "", "": ""])
        Running.owe("mullvad", false, vault: vault)
        Running.owe("", false, vault: vault)
        let none = await Running.owed(vault: vault)
        XCTAssertEqual(none, [:])
        XCTAssertFalse(exists("forget-sealed.json"))
    }

    /// An owed drop whose write failed isn't lost: the next change writes it too.
    func testAnOwedDropThatCouldNotBeWrittenIsWrittenWithTheNextChange() async throws {
        let key = key
        let vault = Sealed(dir: dir, key: { key.withLock { $0 } })
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        // A folder that can't be written: the write fails.
        try readOnly(true)
        Running.owe("mullvad", true, vault: vault)
        await FileWork.shared.drain()
        XCTAssertFalse(exists("forget-sealed.json"))
        // Tried again while the folder still can't be written: still kept.
        Running.retryOwed(vault: vault)
        await FileWork.shared.drain()
        XCTAssertFalse(exists("forget-sealed.json"))
        try readOnly(false)
        // Written again without another change (a settling of the drops, or the quit), before the queue drains.
        Running.retryOwed(vault: vault)
        await FileWork.shared.drain()
        let file = dir.appending(path: "forget-sealed.json")
        XCTAssertEqual(try JSONDecoder().decode([String: String].self, from: Data(contentsOf: file)), ["mullvad": ""])
        Running.owe("ivpn", true, vault: vault)
        await FileWork.shared.drain()
        let written = try JSONDecoder().decode([String: String].self, from: Data(contentsOf: file))
        XCTAssertEqual(written, ["mullvad": "", "ivpn": ""])
        // Nothing unsaved: a retry leaves the file as it is.
        try Data("not json".utf8).write(to: file)
        Running.retryOwed(vault: vault)
        await FileWork.shared.drain()
        XCTAssertEqual(try Data(contentsOf: file), Data("not json".utf8))
        try FileManager.default.removeItem(at: file)
    }

    /// Turning Connect on Demand off that wasn't saved is on disk until it is: the user's Off, or one decided again; one
    /// that can't be read is decided again, never forgotten.
    func testAnOwedOnDemandOffSurvivesARelaunch() async throws {
        let key = key
        let vault = Sealed(dir: dir, key: { key.withLock { $0 } })
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let none = await Running.onDemandOwed(vault: vault)
        XCTAssertNil(none)
        for owed in [Lifecycle.OnDemandOwed.off, .hold] {
            Running.onDemandOwed(owed, vault: vault)
            let read = await Running.onDemandOwed(vault: vault)
            XCTAssertEqual(read, owed)
        }
        Running.onDemandOwed(nil, vault: vault)
        let cleared = await Running.onDemandOwed(vault: vault)
        XCTAssertNil(cleared)
        XCTAssertFalse(exists("ondemand-off"))
        try Data("?".utf8).write(to: dir.appending(path: "ondemand-off"))
        let unknown = await Running.onDemandOwed(vault: vault)
        XCTAssertEqual(unknown, .hold)
        // One that can't be written says so, so it is written again later.
        try FileManager.default.removeItem(at: dir.appending(path: "ondemand-off"))
        try readOnly(true)
        let written = expectation(description: "written")
        Running.onDemandOwed(.off, vault: vault) { XCTAssertFalse($0); written.fulfill() }
        await fulfillment(of: [written], timeout: 5)
        try readOnly(false)
        let ok = expectation(description: "written again")
        Running.onDemandOwed(.off, vault: vault) { XCTAssertTrue($0); ok.fulfill() }
        await fulfillment(of: [ok], timeout: 5)
    }

    /// Earlier versions only stored "something is pending": everything is deleted.
    func testAnOldPendingFlagDeletesEverything() async throws {
        _ = await signedIn()
        defaults.set(true, forKey: "forgetAllPending")
        XCTAssertTrue(store().accounts.isEmpty)
        XCTAssertTrue(Store.credentialFiles.allSatisfy { !exists($0) })
    }

    /// A keychain that can't be read says nothing about the files: they are held, never copied as ".bad", and come back
    /// once the key does. A file the key really can't open is kept as ".bad".
    func testBadCopiesOnlyWhenTheKeyWasReadable() async throws {
        _ = await signedIn()
        for name in Store.credentialFiles where name.hasSuffix(".bad") { try FileManager.default.removeItem(at: dir.appending(path: name)) }
        let real = key.withLock { $0 }
        key.withLock { $0 = nil }
        let locked = store()
        XCTAssertTrue(locked.accounts.isEmpty)
        XCTAssertTrue(locked.isHeld)
        XCTAssertFalse(exists("accounts.bin.bad"))
        XCTAssertFalse(exists("setup.bin.bad"))
        key.withLock { $0 = real }
        XCTAssertEqual(locked.reloadHeld(), ["accounts.bin", "setup.bin"])
        XCTAssertEqual(locked.accounts, ["mullvad": "A"])
        XCTAssertFalse(locked.isHeld)
        // Another key (a reset keychain): the file is unreadable for real.
        key.withLock { $0 = SymmetricKey(size: .bits256) }
        let reset = store()
        XCTAssertTrue(reset.accounts.isEmpty)
        XCTAssertTrue(exists("accounts.bin.bad"))
    }

    /// Whoever must act before a held file's contents are used (Proton's lists, before a takeover reads the accounts) is
    /// told inside `reloadHeld`, once, and not when nothing came back.
    func testHeldFilesComingBackAreToldBeforeTheCallerUsesThem() async throws {
        _ = await signedIn()
        let real = key.withLock { $0 }
        key.withLock { $0 = nil }
        let locked = store()
        var told: [[String: String]] = []
        locked.heldReloaded = { told.append(locked.accounts) }
        XCTAssertEqual(locked.reloadHeld(), [])
        XCTAssertTrue(told.isEmpty)
        key.withLock { $0 = real }
        locked.reloadHeld()
        XCTAssertEqual(told, [["mullvad": "A"]])
        locked.reloadHeld()
        XCTAssertEqual(told.count, 1)
    }

    /// What the widgets read (`setupStandIn`) is observed: once the keychain answers and the stand-in is gone, whoever
    /// watched it is told, even where no other field changed.
    func testTheStandInStateIsObserved() async throws {
        _ = await signedIn()
        let real = key.withLock { $0 }
        key.withLock { $0 = nil }
        let locked = store()
        XCTAssertTrue(locked.setupStandIn)
        key.withLock { $0 = real }
        let told = Mutex(false)
        withObservationTracking { _ = locked.setupStandIn } onChange: { told.withLock { $0 = true } }
        locked.reloadHeld()
        XCTAssertFalse(locked.setupStandIn)
        XCTAssertTrue(told.withLock { $0 })
    }

    /// Held at launch, then the file turns out not to open once the key answers: kept as ".bad" before anything replaces it.
    func testAFileFoundBadAfterUnlockIsKept() async throws {
        _ = await signedIn()
        try FileManager.default.removeItem(at: dir.appending(path: "accounts.bin.bad"))
        try Data("not sealed".utf8).write(to: dir.appending(path: "accounts.bin"))
        let real = key.withLock { $0 }
        key.withLock { $0 = nil }
        let locked = store()
        XCTAssertTrue(locked.isHeld)
        key.withLock { $0 = real }
        locked.reloadHeld()
        XCTAssertTrue(exists("accounts.bin.bad"))
    }

    /// A second file that won't open replaces the ".bad" an earlier incident left, before a change writes over it; one
    /// that can't be kept as ".bad" at all is held, so a change never replaces it.
    func testASecondUnreadableFileIsKeptOverAnEarlierBadCopy() async throws {
        _ = await signedIn()
        let first = Data("first incident".utf8), second = Data("second incident".utf8)
        try first.write(to: dir.appending(path: "accounts.bin.bad"))
        try second.write(to: dir.appending(path: "accounts.bin"))
        let s = store()
        XCTAssertTrue(s.accounts.isEmpty)
        XCTAssertFalse(s.isHeld)
        XCTAssertEqual(try Data(contentsOf: dir.appending(path: "accounts.bin.bad")), second)
        s.account("ivpn", "B")
        await settle()
        XCTAssertEqual(try Data(contentsOf: dir.appending(path: "accounts.bin.bad")), second)
        // The copy fails (what is at ".bad" can't be removed): held, and the change leaves the file as it is.
        let fm = FileManager.default, bad = dir.appending(path: "accounts.bin.bad"), locked = bad.appending(path: "locked")
        try fm.removeItem(at: bad)
        try fm.createDirectory(at: locked, withIntermediateDirectories: true)
        fm.createFile(atPath: locked.appending(path: "f").path, contents: Data())
        try fm.setAttributes([.posixPermissions: 0o555], ofItemAtPath: locked.path)
        defer { try? fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: locked.path) }
        try second.write(to: dir.appending(path: "accounts.bin"))
        let stuck = store()
        XCTAssertTrue(stuck.isHeld)
        stuck.account("ivpn", "C")
        await settle()
        XCTAssertTrue(stuck.unsaved)
        XCTAssertEqual(try Data(contentsOf: dir.appending(path: "accounts.bin")), second)
        // Once the copy can be made, it is, and a change may follow.
        try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: locked.path)
        stuck.account("ivpn", "C")
        await settle()
        XCTAssertEqual(try Data(contentsOf: bad), second)
        XCTAssertFalse(stuck.isHeld)
        stuck.account("ivpn", "D")
        await settle()
        XCTAssertFalse(stuck.unsaved)
        XCTAssertNotEqual(try Data(contentsOf: dir.appending(path: "accounts.bin")), second)
    }

    /// A value that won't encode (a date that isn't a number) is a failed save: the file stays, the change is unsaved.
    func testASetupThatWontEncodeLeavesTheFileAndIsReportedUnsaved() async throws {
        let s = await signedIn()
        let before = try Data(contentsOf: dir.appending(path: "setup.bin"))
        s.update { $0.pendingSwitch = ProfileSwitch(id: UUID(), target: "x", when: Date(timeIntervalSinceReferenceDate: .nan), switched: Profile(name: "x", defaultRoute: DIRECT)) }
        await settle()
        XCTAssertEqual(try Data(contentsOf: dir.appending(path: "setup.bin")), before)
        XCTAssertTrue(s.unsaved)
    }

    /// Saved setups decode as before, the current format and the first build's alike; read strictly, a field that is
    /// there but can't be read fails, which is how the store tells a malformed file to keep as ".bad".
    func testSetupDecodingKeepsValidFilesAndRefusesMalformedValues() throws {
        let peer = #"{"name":"home","privateKey":"k","address":["10.0.0.2/32"],"publicKey":"p","endpoint":"host:51820","allowedIps":["0.0.0.0/0"]}"#
        // Current format: every kind of route, profiles, a pending switch, home, servers, options.
        var s = Setup()
        let wg = try JSONDecoder().decode(WgPeer.self, from: Data(peer.utf8))
        s.routes = [Route(id: "nl", loc: Location(countryId: 153, countryCode: "NL", country: "Netherlands")),
                    Route(id: "pin", loc: Location(provider: "mullvad", countryCode: "SE", country: "Sweden", region: "se-got",
                                                   pinned: Server(name: "se-got-wg-001", host: "h", ip: "203.0.113.7", publicKey: "pk", load: 3, city: "Gothenburg", country: "Sweden")), hue: 1),
                    Route(id: "w", wg: wg, hue: 2),
                    Route(id: "o", ovpn: OvpnProfile(name: "o", config: "client", username: "u", password: "pw"), hue: 3),
                    Route(id: "ss", ss: SsProfile(name: "s", server: "ss.example", port: 8388, method: "chacha20-ietf-poly1305", password: "pw"), hue: 4),
                    Route(id: "ts", tsExit: "100.64.0.1", tsName: "exit", hue: 5)]
        s.defaultRoute = "pin"
        s.apps = ["com.a": "w", "com.b": BLOCK, "com.c": DIRECT]; s.requireKillSwitchForBlocks()
        s.profiles = [Profile(name: "Work", defaultRoute: "nl", apps: ["com.a": "o"])]
        s.pendingSwitch = ProfileSwitch(id: UUID(), target: "Work", when: Date(timeIntervalSinceReferenceDate: 800_000_000), switched: s.profiles[0])
        s.profileSalt = "salt"
        s.home = Home(tailscale: true, subnets: ["192.168.178.0/24"]); s.home.wg = wg
        s.servers = [OwnServer(id: "x", wg: wg)]
        s.opts = ["nord": ["protect": "on"]]
        let encoder = JSONEncoder()
        encoder.userInfo[Setup.includeProfileSalt] = true
        XCTAssertEqual(try JSONDecoder().decode(Setup.self, from: encoder.encode(s)), s)
        // The first build's format: no options, profiles or salt; Prefs with customDns and no filter; Route.filter a Bool;
        // a WireGuard peer without keepalive.
        let first = #"{"routes":[{"id":"nl","loc":{"provider":"nord","countryId":153,"countryCode":"NL","country":"Netherlands"},"hue":0,"filter":false},"#
            + #"{"id":"us","loc":{"provider":"nord","countryId":228,"countryCode":"US","country":"United States","pinned":{"name":"us1","host":"us1.example","ip":"203.0.113.5","publicKey":"pk","load":10,"city":"","country":""}},"hue":1,"filter":true},"#
            + #"{"id":"w","loc":{"provider":"nord"},"wg":\#(peer),"hue":2,"filter":false}],"defaultRoute":"nl","apps":{"com.a":"us","com.b":"w"},"#
            + #""favorites":[{"provider":"nord","countryId":228,"countryCode":"US","country":"United States"}],"home":{"tailscale":false,"subnets":[]},"#
            + #""prefs":{"threatProtection":true,"customDns":[],"lan":true,"stats":false,"killSwitch":false,"alwaysOn":false},"servers":[]}"#
        let old = try JSONDecoder().decode(Setup.self, from: Data(first.utf8))
        XCTAssertEqual(old.routes.map(\.id), ["nl", "us", "w"])
        // A route whose server source can't be read is left out on its own, not turned into "Nord, Fastest"; the apps
        // that were on it are blocked until the user moves them, and the other routes are kept.
        let brokenWg = #"{"routes":[{"id":"nl"},{"id":"w","wg":{"name":"x"}}],"defaultRoute":"nl","apps":{"com.a":"w","com.b":"nl"}}"#
        let partial = try JSONDecoder().decode(Setup.self, from: Data(brokenWg.utf8))
        XCTAssertEqual(partial.routes.map(\.id), ["nl"])
        XCTAssertEqual(partial.apps, ["com.a": BLOCK, "com.b": "nl"])
        XCTAssertEqual(partial.blockedForLostRoute, 1)
        // A saved profile's apps on that route are blocked too, not left to follow the profile's default.
        let withProfile = #"{"routes":[{"id":"nl"},{"id":"w","wg":{"name":"x"}}],"defaultRoute":"nl","profiles":[{"name":"Work","defaultRoute":"nl","apps":{"com.a":"w","com.b":"nl"}}]}"#
        let profiled = try JSONDecoder().decode(Setup.self, from: Data(withProfile.utf8))
        XCTAssertEqual(profiled.profiles.first?.apps, ["com.a": BLOCK, "com.b": "nl"])
        // Protection that can't be read stays on; one that is simply missing takes its default.
        let unreadable = try JSONDecoder().decode(Setup.self, from: Data(#"{"prefs":{"killSwitch":"yes","alwaysOn":null}}"#.utf8))
        XCTAssertTrue(unreadable.prefs.killSwitch)
        XCTAssertTrue(unreadable.prefs.alwaysOn)
        XCTAssertFalse(try JSONDecoder().decode(Setup.self, from: Data(#"{"prefs":{}}"#.utf8)).prefs.killSwitch)
        XCTAssertEqual(old.routes[1].loc.pinned?.name, "us1")
        XCTAssertEqual(old.routes[2].wg?.allowedIps, ["0.0.0.0/0"])
        XCTAssertEqual(old.apps, ["com.a": "us", "com.b": "w"])
        XCTAssertEqual(old.favorites.map(\.countryCode), ["US"])
        // Missing: the default, as before; null only where no value is needed.
        let sparse = try JSONDecoder().decode(Setup.self, from: Data(#"{"routes":[{"id":"x","wg":null}],"profile":null}"#.utf8))
        XCTAssertEqual(sparse.routes.first?.hue, 0)
        XCTAssertNil(sparse.routes.first?.wg)
        // There but unreadable: read strictly, the whole file fails, rather than one route quietly becoming "Nord, Fastest".
        let noAllowed = peer.replacingOccurrences(of: #","allowedIps":["0.0.0.0/0"]"#, with: "")
        for bad in [#"{"routes":[{"id":"w","wg":\#(noAllowed)}],"defaultRoute":"w"}"#, #"{"routes":[{"id":"x","hue":"one"}]}"#,
                    #"{"routes":[{"id":"o","ovpn":{"name":"o"}}]}"#, #"{"home":{"wg":\#(noAllowed)}}"#, #"{"prefs":{"lan":"yes"}}"#,
                    #"{"apps":["com.a"]}"#, #"{"apps":null}"#, #"{"routes":[{"id":"x","hue":null}]}"#, #"{"prefs":{"killSwitch":null}}"#] {
            XCTAssertThrowsError(try SavedDecoding.$strict.withValue(true) { try JSONDecoder().decode(Setup.self, from: Data(bad.utf8)) }, bad)
            XCTAssertNoThrow(try JSONDecoder().decode(Setup.self, from: Data(bad.utf8)), bad)
        }
        // The sealed record: a malformed value inside it takes its default as before (the routes stay); a record without
        // its setup is unknown, not a default setup read from the wrapper.
        var mullvad = Setup()
        mullvad.routes = [Route(id: "m", loc: Location(provider: "mullvad"))]; mullvad.defaultRoute = "m"
        let wrapped = try JSONEncoder().encode(Running.SealedState(setup: mullvad, linked: ["m"]))
        XCTAssertEqual(Running.decodeSealed(wrapped)?.setup.routes.first?.loc.provider, "mullvad")
        let broken = String(decoding: wrapped, as: UTF8.self).replacingOccurrences(of: #""lan":true"#, with: #""lan":"yes""#)
        XCTAssertNotEqual(broken, String(decoding: wrapped, as: UTF8.self))
        XCTAssertEqual(Running.decodeSealed(Data(broken.utf8))?.setup.routes.first?.loc.provider, "mullvad")
        XCTAssertNil(Running.decodeSealed(Data(#"{"linked":["m"]}"#.utf8)))
    }

    /// A cached catalogue is fresh for a day after it was written, and not when its date is ahead of the clock.
    func testACatalogueDatedInTheFutureIsNotFresh() async throws {
        let s = store()
        s.countries("nord", [])
        await settle()
        let file = dir.appending(path: "countries-nord.bin").path
        XCTAssertTrue(s.countriesFresh("nord"))
        for (age, fresh) in [(-3_600.0, false), (-60.0, false), (90_000.0, false), (3_600.0, true)] {
            try FileManager.default.setAttributes([.modificationDate: Date.now.addingTimeInterval(-age)], ofItemAtPath: file)
            XCTAssertEqual(s.countriesFresh("nord"), fresh, "\(age)")
        }
    }

    /// A setup that opens but holds one malformed value (relaunched during a blocking pause, say): its blocks and the rest
    /// load as they are, the bad value takes its default as before, and the file is kept as ".bad" before anything is
    /// saved over it.
    func testASetupWithOneMalformedValueKeepsItsBlocksAndTheOriginal() async throws {
        var s = Setup()
        s.apps = ["com.blocked": BLOCK, "com.vpn": "nl"]; s.requireKillSwitchForBlocks()
        var json = try XCTUnwrap(String(data: JSONEncoder().encode(s), encoding: .utf8))
        json = json.replacingOccurrences(of: #""stats":false"#, with: #""stats":"FAKE""#)
        XCTAssertTrue(json.contains("FAKE"))
        let vault = Sealed(dir: dir, key: { [key] in key.withLock { $0 } })
        XCTAssertTrue(vault.write("setup.bin", Data(json.utf8)))
        let original = try Data(contentsOf: dir.appending(path: "setup.bin"))
        let loaded = store()
        XCTAssertEqual(loaded.setup.apps, s.apps)
        XCTAssertEqual(loaded.setup.prefs.killLevel, s.prefs.killLevel)
        XCTAssertFalse(loaded.isHeld)
        XCTAssertEqual(try Data(contentsOf: dir.appending(path: "setup.bin.bad")), original)
        loaded.update { $0.apps["com.other"] = DIRECT }
        await settle()
        XCTAssertEqual(try Data(contentsOf: dir.appending(path: "setup.bin.bad")), original)
        XCTAssertEqual(store().setup.apps["com.blocked"], BLOCK)
        // The copy can't be made (what is at ".bad" can't be removed): the blocks still load, and a new block is saved as
        // before, so it survives a restart. Protection comes before the copy.
        let fm = FileManager.default, bad = dir.appending(path: "setup.bin.bad"), locked = bad.appending(path: "locked")
        XCTAssertTrue(vault.write("setup.bin", Data(json.utf8)))
        try fm.removeItem(at: bad)
        try fm.createDirectory(at: locked, withIntermediateDirectories: true)
        fm.createFile(atPath: locked.appending(path: "f").path, contents: Data())
        try fm.setAttributes([.posixPermissions: 0o555], ofItemAtPath: locked.path)
        defer { try? fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: locked.path) }
        let stuck = store()
        XCTAssertEqual(stuck.setup.apps, s.apps)
        XCTAssertFalse(stuck.isHeld)
        stuck.update { $0.apps["com.more"] = BLOCK }
        await settle()
        XCTAssertFalse(stuck.unsaved)
        XCTAssertEqual(store().setup.apps["com.more"], BLOCK)
        XCTAssertEqual(store().setup.apps["com.blocked"], BLOCK)
    }

    func testProviderSignOutCannotSealDirectFallbackWithSavedBlocks() async throws {
        let s = store()
        s.account("ivpn", "first account fixture")
        s.account("mullvad", "second account fixture")
        s.update {
            $0.apps["com.example.blocked"] = BLOCK
            $0.sites["blocked.example"] = BLOCK
        }
        s.account("ivpn", nil)
        XCTAssertEqual(Set(s.accounts.keys), ["mullvad"])
        // The signed-out copy was dropped and macOS refused to save Connect on Demand off.
        let empty = Lifecycle.Engine(running: nil, durable: nil, foreign: false, startable: false, fallback: false)
        XCTAssertTrue(Lifecycle.fallbackNeeded(onDemand: true, engine: empty))
        XCTAssertNil(s.fallbackScope, "Neither blocked traffic rule can be forwarded by a Direct fallback")
        s.update { $0.sites = [:] }
        XCTAssertNil(s.fallbackScope, "An app Block alone prevents a new Direct fallback")
        s.update {
            $0.apps = [:]
            $0.sites["blocked.example"] = BLOCK
        }
        XCTAssertNil(s.fallbackScope, "A website Block alone prevents a new Direct fallback")
        s.update { $0.sites = [:] }
        let scope = try XCTUnwrap(s.fallbackScope)
        let json = try Compiler.fallback(prefs: scope.prefs, selfPattern: "/unbraid")
        XCTAssertTrue(ConfigVet.isFallback(try ConfigVet.check(json)))
        await settle()
    }

    func testTailscaleSignOutClearsSavedCredentialsBeforeLogoutReturns() async {
        let s = store()
        s.update {
            $0.home.tailscale = true
            $0.home.tsAuthKey = "synthetic-key"
            $0.home.tsEnrolled = "fixture-node"
        }
        await settle()
        XCTAssertNotNil(store().setup.home.tsAuthKey)
        XCTAssertNotNil(store().setup.home.tsEnrolled)

        s.extensionWipePending = true
        s.clearTailscaleSignOutCredentials()
        // Quit drains saves at this point, with logout and disconnect still outstanding.
        await FileWork.shared.drain()
        let reopened = store()
        XCTAssertTrue(reopened.extensionWipePending)
        XCTAssertNil(reopened.setup.home.tsAuthKey)
        XCTAssertNil(reopened.setup.home.tsEnrolled)
        XCTAssertTrue(reopened.setup.tailscaleConfigured, "The ongoing logout can still see that Tailscale was configured")
    }

    func testASignOutThatLeftTheVPNOnIsOwedAfterAQuit() {
        defaults.set("a1", forKey: "tailscaleRetiring")
        let s = store()
        XCTAssertTrue(s.extensionWipePending, "every start erases first")
        XCTAssertEqual(s.pendingErasures, ["a1"])
        s.extensionWipePending = false
        XCTAssertFalse(store().extensionWipePending, "owed once")
    }

    func testARetiringErasureDoesNotHoldBackTheEngine() {
        let s = store()
        s.oweErase(account: "a1")
        XCTAssertTrue(s.retireErase(account: "a1"))
        XCTAssertFalse(s.extensionWipePending, "an owed erase stops every reload, also the one without the account")
        XCTAssertEqual(s.retiringErase, "a1")
        XCTAssertEqual(store().pendingErasures, ["a1"], "a quit meanwhile")

        let done = store()
        done.extensionWipePending = false
        done.oweErase(account: "")
        XCTAssertTrue(done.retireErase(account: ""), "the first account has no id")
        done.endRetiring()
        XCTAssertNil(done.retiringErase)
        XCTAssertFalse(store().extensionWipePending)
    }

    func testAnotherOwedErasureIsNeverRetired() {
        for other in ["a2", nil] as [String?] {
            let s = store()
            s.oweErase(account: "a1")
            s.oweErase(account: other)
            XCTAssertFalse(s.retireErase(account: "a1"))
            XCTAssertTrue(s.extensionWipePending)
            XCTAssertNil(s.retiringErase)
            s.extensionWipePending = false
        }
    }

    func testTailscaleSignOutQueuesCredentialClearBeforeLogout() throws {
        // The host-less target cannot instantiate the app model or talk to the VPN.
        let file = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appending(path: "App/AppModel.swift")
        let source = try String(contentsOf: file, encoding: .utf8)
        let start = try XCTUnwrap(source.range(of: "private func changeTailscale(to credentials:"))
        let erase = try XCTUnwrap(source.range(of: "vpn.requestErase()", range: start.upperBound..<source.endIndex))
        let logout = try XCTUnwrap(source.range(of: "await leaveTailnet()", range: erase.upperBound..<source.endIndex))
        XCTAssertTrue(source[erase.upperBound..<logout.lowerBound].contains("if credentials == nil { store.clearTailscaleSignOutCredentials() }"))
    }

    func testSignOutAllQueuesCredentialRemovalBeforeVPNStops() async {
        let s = store()
        s.account("mullvad", "fixture account")
        s.update {
            $0.home.tailscale = true
            $0.home.tsAuthKey = "fixture-key"
            $0.home.tsEnrolled = "fixture-node"
        }
        await settle()
        let saved = store()
        XCTAssertFalse(saved.accounts.isEmpty)
        XCTAssertNotNil(saved.setup.home.tsAuthKey)
        XCTAssertNotNil(saved.setup.home.tsEnrolled)

        s.beginForgetAll()
        XCTAssertNil(s.setup.home.tsAuthKey)
        XCTAssertNil(s.setup.home.tsEnrolled)
        XCTAssertTrue(s.setup.tailscaleConfigured)
        XCTAssertFalse(s.accounts.isEmpty, "The active account stays available until the VPN stops")
        // A separate provider sign-out can finish cleaning up unreadable copies during the wait.
        await s.forgetBadCopies()
        await FileWork.shared.drain()
        let reopened = store()
        XCTAssertTrue(reopened.accounts.isEmpty)
        XCTAssertNil(reopened.setup.home.tsAuthKey)
        XCTAssertNil(reopened.setup.home.tsEnrolled)
        XCTAssertFalse(exists("setup.bin"))
        XCTAssertFalse(exists("accounts.bin"))
    }

    func testQuitDuringUnansweredTailnetLogoutStopsVPNAndDeletesCredentials() async {
        let saved = await signedIn()
        saved.update { $0.home.tailscale = true }
        await settle()
        XCTAssertTrue(Store.credentialFiles.allSatisfy(exists))
        saved.beginForgetAll()

        let (requests, requested) = AsyncStream<Void>.makeStream()
        let (replies, reply) = AsyncStream<Bool>.makeStream()
        defer { reply.finish() }
        var running = true
        var onDemand = true
        let work = SignOutAllLocalWork(
            leaveTailnet: {
                // The fake extension receives tailscaleLogout but never replies. Cancelling the
                // wait returns nil, like the app's extension call does when cancelled.
                requested.yield(())
                requested.finish()
                var answers = replies.makeAsyncIterator()
                return await answers.next() ?? false
            },
            stop: {
                XCTAssertTrue(self.exists("accounts.bin"), "Stop before deleting the active account")
                onDemand = false
                running = false
            },
            forget: {
                XCTAssertFalse(running)
                XCTAssertFalse(onDemand)
                return await saved.forgetAll()
            }
        )
        var request = requests.makeAsyncIterator()
        _ = await request.next()
        XCTAssertTrue(running)
        XCTAssertTrue(onDemand)

        let finished = await bounded(2) { await work.settleForQuit() }
        XCTAssertTrue(finished, "Quit must finish local cleanup without an extension reply")
        XCTAssertFalse(running)
        XCTAssertFalse(onDemand)
        XCTAssertTrue(Store.credentialFiles.allSatisfy { !exists($0) })
        if finished {
            let (loggedOut, erased) = await work.result.value
            XCTAssertEqual(loggedOut, false)
            XCTAssertTrue(erased)
        }
    }

    /// The server's answer to a NetBird sign-out decides what is forgotten here: a quit waits for it as for the others.
    func testAQuitWaitsForANetbirdSignOut() throws {
        let file = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appending(path: "App/AppModel.swift")
        let source = try String(contentsOf: file, encoding: .utf8)
        func code(_ start: String) throws -> Substring {
            let from = try XCTUnwrap(source.range(of: start)).upperBound
            return source[from..<(try XCTUnwrap(source.range(of: "\n    }\n", range: from..<source.endIndex)).lowerBound)]
        }
        let settle = try code("func settleSignOuts() async {")
        XCTAssertTrue(settle.contains("await netbirdSignOutTask?.value"))
        for other in ["Array(signOutTasks.values)", "await tailscaleSignOutTask?.value", "await signOutAllTask?.value"] {
            XCTAssertTrue(settle.contains(other), other)
        }
        let signOut = try code("func signOutNetbird() async {")
        XCTAssertTrue(signOut.contains("netbirdSignOutTask == nil else { return }"), "a second click never replaces the one waited for")
        XCTAssertTrue(signOut.contains("defer { netbirdSignOutTask = nil }"))
        XCTAssertTrue(signOut.contains("netbirdSignOutTask = task\n        await task.value"))
    }

    func testSignOutAllQueuesRemovalBeforeWaitsAndJoinsQuitDrain() throws {
        let file = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appending(path: "App/AppModel.swift")
        let source = try String(contentsOf: file, encoding: .utf8)
        let drainStart = try XCTUnwrap(source.range(of: "func settleSignOuts() async {"))
        let start = try XCTUnwrap(source.range(of: "func signOutAll() async {", range: drainStart.upperBound..<source.endIndex))
        XCTAssertTrue(source[drainStart.upperBound..<start.lowerBound].contains("await signOutAllTask?.value"))

        let end = try XCTUnwrap(source.range(of: "func protonSetup(", range: start.upperBound..<source.endIndex))
        let signOut = source[start.upperBound..<end.lowerBound]
        let firstWait = try XCTUnwrap(signOut.range(of: "await "))
        XCTAssertTrue(signOut[..<firstWait.lowerBound].contains("store.beginForgetAll()"))
        XCTAssertTrue(signOut.contains("signOutAllTask = task\n        await task.value"))
        XCTAssertTrue(signOut.contains("leaveTailnet: { await self.leaveTailnet() }"))
        XCTAssertTrue(signOut.contains("stop: { await self.vpn.disconnect() }"))
        XCTAssertTrue(signOut.contains("await store.forgetAll()"))

        let quit = try String(contentsOf: file.deletingLastPathComponent().appending(path: "UnbraidApp.swift"), encoding: .utf8)
        let local = try XCTUnwrap(quit.range(of: "await AppModel.shared.settleSignOutAllForQuit()"))
        XCTAssertTrue(quit[local.upperBound...].contains("await bounded(10) { await AppModel.shared.settleSignOuts() }"))
    }

    func testFallbackScopePreservesKnownPreferencesAndNewerAbsence() throws {
        let vault = Sealed(dir: dir, key: { [key] in key.withLock { $0 } })
        var setup = Setup()
        setup.prefs.killLevel = .home
        setup.profileSalt = UUID().uuidString
        XCTAssertTrue(vault.write("setup.bin", try Setup.trustedEncoder(includeProfileSalt: true).encode(setup)))
        let known = store()
        XCTAssertEqual(known.fallbackScope?.prefs.killLevel, .home)

        XCTAssertTrue(vault.write("setup.bin", Data(#"{"version":99}"#.utf8)))
        let newer = store()
        XCTAssertTrue(newer.newerSetup)
        XCTAssertNil(newer.fallbackScope)
    }

    func testFallbackScopeRequiresReadableSetup() async throws {
        let vault = Sealed(dir: dir, key: { [key] in key.withLock { $0 } })
        var setup = Setup()
        setup.prefs.killLevel = .home
        setup.profileSalt = UUID().uuidString
        XCTAssertTrue(vault.write("setup.bin", try Setup.trustedEncoder(includeProfileSalt: true).encode(setup)))

        let real = key.withLock { $0 }
        key.withLock { $0 = nil }
        let locked = store()
        XCTAssertTrue(locked.isHeld)
        XCTAssertFalse(locked.newerSetup)
        XCTAssertNil(locked.fallbackScope, "An unread setup cannot supply fallback preferences")
        key.withLock { $0 = real }
        locked.reloadHeld()
        let known = try XCTUnwrap(locked.fallbackScope)
        XCTAssertEqual(known.prefs.killLevel, .home)

        locked.update { $0.apps["fixture"] = DIRECT }
        let newer = try XCTUnwrap(locked.fallbackScope)
        XCTAssertEqual(newer.prefs, known.prefs)
        XCTAssertNotEqual(newer, known, "A new setup revision supersedes a snapshot even with the same preferences")
        await settle()

        // Hold only accounts by refusing its recovery copy. The setup is still readable with its exact preferences.
        let accountFile = dir.appending(path: "accounts.bin")
        let badCopy = dir.appending(path: "accounts.bin.bad")
        let missing = dir.appending(path: "missing-copy-target")
        try Data("unread account fixture".utf8).write(to: accountFile)
        // fileExists follows the dangling symlink, but copyItem still refuses the occupied destination.
        try FileManager.default.createSymbolicLink(at: badCopy, withDestinationURL: missing)
        XCTAssertFalse(FileManager.default.fileExists(atPath: badCopy.path))
        XCTAssertThrowsError(try FileManager.default.copyItem(at: accountFile, to: badCopy))
        let accountsHeld = store()
        XCTAssertTrue(accountsHeld.isHeld)
        XCTAssertFalse(accountsHeld.newerSetup)
        XCTAssertEqual(accountsHeld.fallbackScope?.prefs.killLevel, .home)
    }

    func testFallbackScopeRefusesCorruptSetupWhenRecoveryCopyCannotBeKept() async throws {
        let vault = Sealed(dir: dir, key: { [key] in key.withLock { $0 } })
        XCTAssertTrue(vault.keyAvailable)
        let setupFile = dir.appending(path: "setup.bin")
        let badCopy = dir.appending(path: "setup.bin.bad")
        let missing = dir.appending(path: "missing-copy-target")
        let original = Data("unread setup fixture".utf8)
        try original.write(to: setupFile)
        try FileManager.default.createSymbolicLink(at: badCopy, withDestinationURL: missing)
        XCTAssertFalse(FileManager.default.fileExists(atPath: badCopy.path))
        XCTAssertThrowsError(try FileManager.default.copyItem(at: setupFile, to: badCopy))
        let target = try FileManager.default.destinationOfSymbolicLink(atPath: badCopy.path)
        let s = store()
        XCTAssertTrue(s.isHeld)
        XCTAssertFalse(s.newerSetup)
        XCTAssertNil(s.fallbackScope)

        s.update { $0.apps["attempt"] = DIRECT }
        s.retrySave()
        await settle()

        XCTAssertTrue(s.isHeld)
        XCTAssertNil(s.fallbackScope)
        XCTAssertEqual(try Data(contentsOf: setupFile), original)
        XCTAssertEqual(try FileManager.default.destinationOfSymbolicLink(atPath: badCopy.path), target)
    }

    func testStartFreshForgetsTheLocalTailscaleName() async throws {
        let vault = Sealed(dir: dir, key: { [key] in key.withLock { $0 } })
        XCTAssertTrue(vault.write("setup.bin", Data(#"{"version":99,"routes":[{"id":"main"}],"defaultRoute":"main","apps":{},"sites":{},"opts":{}}"#.utf8)))
        let s = store()
        XCTAssertTrue(s.newerSetup)
        s.update { $0.localTailscaleName = "synthetic-node" }
        XCTAssertEqual(s.setup.localTailscaleName, "synthetic-node")
        XCTAssertTrue(s.startFresh())
        XCTAssertNil(s.setup.localTailscaleName)
        await settle()
        let reopened = store()
        XCTAssertFalse(reopened.newerSetup, "the reopened store reads the fresh setup, not the newer one")
        XCTAssertNil(reopened.setup.localTailscaleName)
    }

    /// A setup saved by a newer unbraid is never read in part, copied as ".bad" or written over; accounts are as usual.
    /// Start Fresh keeps it as ".newer" and saves the default setup in its place.
    func testASetupFromANewerBuildIsNeverSavedOverUntilStartFresh() async throws {
        let vault = Sealed(dir: dir, key: { [key] in key.withLock { $0 } })
        let newer = Data(#"{"version":99,"routes":[{"id":"main"}],"defaultRoute":"main","apps":{"mail":"BLOCK"},"sites":{"example.com":"BLOCK"},"opts":{}}"#.utf8)
        XCTAssertTrue(vault.write("setup.bin", newer))
        XCTAssertTrue(vault.write("accounts.bin", try JSONEncoder().encode(["mullvad": "A"])))
        var rules = NetworkRules(salt: "salt")
        rules.remember("home", name: "Home network", profile: "Newer profile")
        rules.elsewhere = "Newer profile"
        XCTAssertTrue(vault.write("networks.bin", try JSONEncoder().encode(rules)))
        let original = try Data(contentsOf: dir.appending(path: "setup.bin")), networks = try Data(contentsOf: dir.appending(path: "networks.bin"))
        let s = store()
        XCTAssertTrue(s.newerSetup)
        XCTAssertTrue(s.setupStandIn)
        XCTAssertFalse(s.isHeld)
        XCTAssertEqual(s.setup.apps, [:])
        XCTAssertEqual(s.accounts, ["mullvad": "A"])
        XCTAssertFalse(exists("setup.bin.bad"))
        s.update { $0.apps["com.other"] = DIRECT }
        s.update { _ in }
        let done = expectation(description: "refused")
        s.confirmSetup { ok in XCTAssertFalse(ok); done.fulfill() }
        await fulfillment(of: [done], timeout: 5)
        await settle()
        XCTAssertTrue(s.unsaved)
        XCTAssertEqual(try Data(contentsOf: dir.appending(path: "setup.bin")), original)
        XCTAssertFalse(exists("setup.bin.bad"))
        // Accounts are written as usual.
        s.account("ivpn", "B")
        await settle()
        XCTAssertEqual(store().accounts, ["mullvad": "A", "ivpn": "B"])
        XCTAssertTrue(store().newerSetup)
        // Start Fresh: the newer file is kept beside, the default saved, and a relaunch reads it.
        // A copy that can't be made changes nothing: the newer file is never replaced without one.
        try FileManager.default.createDirectory(at: dir.appending(path: "setup.bin.newer"), withIntermediateDirectories: false)
        try Data("x".utf8).write(to: dir.appending(path: "setup.bin.newer/held"))
        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: dir.path)
        XCTAssertFalse(s.startFresh())
        XCTAssertTrue(s.newerSetup)
        XCTAssertEqual(try Data(contentsOf: dir.appending(path: "setup.bin")), original)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
        try FileManager.default.removeItem(at: dir.appending(path: "setup.bin.newer"))
        XCTAssertTrue(s.startFresh())
        XCTAssertFalse(s.newerSetup)
        await settle()
        XCTAssertFalse(s.unsaved)
        XCTAssertEqual(try Data(contentsOf: dir.appending(path: "setup.bin.newer")), original)
        // The remembered networks are kept beside it, as they were, before any rule is cleared for the default setup.
        XCTAssertEqual(try Data(contentsOf: dir.appending(path: "networks.bin.newer")), networks)
        s.updateNetworks { $0.tidy(profiles: []) }
        await settle()
        XCTAssertNil(store().networks.elsewhere)
        XCTAssertEqual(try Data(contentsOf: dir.appending(path: "networks.bin.newer")), networks)
        let fresh = store()
        XCTAssertFalse(fresh.newerSetup)
        XCTAssertEqual(fresh.setup, Setup())
        XCTAssertEqual(fresh.accounts, ["mullvad": "A", "ivpn": "B"])
        // Sign Out of Everything takes the kept copy too: it can hold keys.
        let forgotten = await fresh.forgetAll()
        XCTAssertTrue(forgotten)
        XCTAssertFalse(exists("setup.bin.newer"))
        XCTAssertFalse(exists("networks.bin.newer"))
    }

    func testUnsupportedDNSRulesProtectEncryptedSetupAcrossUnlockAndRetry() async throws {
        let vault = Sealed(dir: dir, key: { [key] in key.withLock { $0 } })
        let setupFile = dir.appending(path: "setup.bin")
        let priorBad = dir.appending(path: "setup.bin.bad")
        let previousCopy = Data("existing fixture recovery copy".utf8)
        let real = key.withLock { $0 }
        let cases = [
            #"{"version":2,"routes":[],"opts":{},"apps":{"saved":"DIRECT"},"prefs":{"dnsRules":[{"names":"lab","server":"192.0.2.1","via":"wg"}]}}"#,
            #"{"version":"malformed","routes":[],"opts":{},"apps":{"saved":"DIRECT"},"home":{"subnets":true,"tsDns":{"routes":null}}}"#,
        ]
        for initiallyLocked in [false, true] {
            for json in cases {
                key.withLock { $0 = real }
                XCTAssertTrue(vault.write("setup.bin", Data(json.utf8)))
                let original = try Data(contentsOf: setupFile)
                try previousCopy.write(to: priorBad)
                if initiallyLocked { key.withLock { $0 = nil } }
                let s = store()
                XCTAssertEqual(s.isHeld, initiallyLocked)
                XCTAssertEqual(s.newerSetup, !initiallyLocked)
                if initiallyLocked {
                    key.withLock { $0 = real }
                    s.reloadHeld()
                }
                XCTAssertFalse(s.isHeld)
                XCTAssertTrue(s.newerSetup)
                XCTAssertTrue(s.setupStandIn)
                XCTAssertFalse(s.widgetSetupReady)
                XCTAssertNil(s.setup.apps["saved"], "Never adopt unsupported data as legacy routing")

                s.update { $0.apps["attempt"] = DIRECT }
                let finished = expectation(description: "an unsupported setup cannot confirm a save")
                s.confirmSetup { ok in
                    XCTAssertFalse(ok)
                    finished.fulfill()
                }
                await fulfillment(of: [finished], timeout: 5)
                s.retrySave()
                await settle()

                let reopened = store()
                XCTAssertFalse(reopened.isHeld)
                XCTAssertTrue(reopened.newerSetup)
                XCTAssertFalse(reopened.widgetSetupReady)
                XCTAssertEqual(try Data(contentsOf: setupFile), original)
                XCTAssertEqual(try Data(contentsOf: priorBad), previousCopy)
                XCTAssertFalse(exists("setup.bin.newer"))

                let kept = dir.appending(path: "setup.bin.newer")
                let fm = FileManager.default
                try fm.createDirectory(at: kept, withIntermediateDirectories: false)
                try Data("blocked copy target".utf8).write(to: kept.appending(path: "child"))
                try fm.setAttributes([.posixPermissions: 0o500], ofItemAtPath: dir.path)
                do {
                    defer { try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path) }
                    XCTAssertFalse(reopened.startFresh())
                    XCTAssertTrue(reopened.newerSetup)
                    XCTAssertEqual(try Data(contentsOf: setupFile), original)
                }

                try fm.removeItem(at: kept)
                XCTAssertTrue(reopened.startFresh())
                await settle()
                guard exists("setup.bin.newer") else {
                    XCTFail("Start Fresh did not keep a copy of the original setup")
                    continue
                }
                XCTAssertFalse(store().newerSetup)
                XCTAssertEqual(try Data(contentsOf: kept), original)
                XCTAssertEqual(try Data(contentsOf: priorBad), previousCopy)
                try fm.removeItem(at: kept)
            }
        }
    }

    func testStartFreshDoesNotReplaceAChangedUnsupportedSetup() async throws {
        let vault = Sealed(dir: dir, key: { [key] in key.withLock { $0 } })
        let name = "setup.bin"
        let file = dir.appending(path: name)
        let recovery = dir.appending(path: name + ".newer")
        let olderCopy = Data("existing fixture recovery copy".utf8)
        let original = Data(#"{"prefs":{"dnsRules":[{"names":"lab","server":"192.0.2.1","via":"wg"}]}}"#.utf8)
        let replacement = Data(#"{"prefs":{"dnsRules":[{"names":"other","server":"192.0.2.2","via":"ts"}]}}"#.utf8)
        XCTAssertTrue(vault.write(name, original))
        try olderCopy.write(to: recovery)
        let s = store()
        XCTAssertTrue(s.newerSetup)
        XCTAssertTrue(vault.write(name, replacement))
        let exactReplacement = try Data(contentsOf: file)

        XCTAssertFalse(s.startFresh(), "Start Fresh must not replace settings other than the observed setup")
        await settle()
        XCTAssertTrue(s.newerSetup)
        XCTAssertEqual(try Data(contentsOf: file), exactReplacement)
        XCTAssertEqual(try Data(contentsOf: recovery), olderCopy)
    }

    func testUnsupportedSetupResetUsesCurrentObservationAndRequiresItsVerifiedCopy() async throws {
        let vault = Sealed(dir: dir, key: { [key] in key.withLock { $0 } })
        let name = "setup.bin"
        let file = dir.appending(path: name)
        let recovery = dir.appending(path: name + ".newer")
        let original = Data(#"{"prefs":{"dnsRules":[{"names":"lab","server":"192.0.2.1","via":"wg"}]}}"#.utf8)
        XCTAssertTrue(vault.write(name, original))
        XCTAssertTrue(vault.write("accounts.bin", try JSONEncoder().encode(["ivpn": "fixture"])))
        let exactOriginal = try Data(contentsOf: file)
        let s = store()
        let stale = try XCTUnwrap(store().unsupportedSetupReset)
        let approved = try XCTUnwrap(s.unsupportedSetupReset)

        XCTAssertEqual(s.startFresh(unsupported: stale), .changed)
        XCTAssertFalse(s.unsupportedSetupChanged)
        XCTAssertFalse(exists("setup.bin.newer"))
        XCTAssertEqual(try Data(contentsOf: file), exactOriginal)
        // A temporary keychain lock must not publish the copy or revoke the unchanged observation.
        let unlocked = key.withLock { $0 }
        do {
            key.withLock { $0 = nil }
            defer { key.withLock { $0 = unlocked } }
            XCTAssertEqual(s.startFresh(unsupported: approved), .copyFailed)
            XCTAssertEqual(s.unsupportedSetupReset, approved)
            XCTAssertFalse(s.unsupportedSetupChanged)
            XCTAssertFalse(exists("setup.bin.newer"))
            XCTAssertEqual(try Data(contentsOf: file), exactOriginal)
        }
        // Prevent publishing the checked copy without changing the saved setup or its receipt.
        let fm = FileManager.default
        try fm.createDirectory(at: recovery, withIntermediateDirectories: false)
        try Data().write(to: recovery.appending(path: "child"))
        try fm.setAttributes([.posixPermissions: 0o500], ofItemAtPath: dir.path)
        do {
            defer { try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path) }
            XCTAssertEqual(s.startFresh(unsupported: approved), .copyFailed)
            XCTAssertEqual(try Data(contentsOf: file), exactOriginal)
        }
        try fm.removeItem(at: recovery)
        XCTAssertEqual(s.startFresh(unsupported: approved), .started)
        await settle()
        XCTAssertEqual(try Data(contentsOf: recovery), exactOriginal)
        XCTAssertNil(s.setupReadBlock)
        XCTAssertEqual(store().accounts, ["ivpn": "fixture"])
        XCTAssertEqual(s.startFresh(unsupported: approved), .changed)
    }

    func testConfirmedUnsupportedSetupMismatchRequiresAReopen() async throws {
        let vault = Sealed(dir: dir, key: { [key] in key.withLock { $0 } })
        let name = "setup.bin"
        let file = dir.appending(path: name)
        let recovery = dir.appending(path: name + ".newer")
        let original = Data(#"{"prefs":{"dnsRules":[{"names":"lab","server":"192.0.2.1","via":"wg"}]}}"#.utf8)
        let replacement = Data(#"{"prefs":{"dnsRules":[{"names":"lab","server":"192.0.2.2","via":"wg"}]}}"#.utf8)
        XCTAssertTrue(vault.write(name, original))
        XCTAssertTrue(vault.write(name + ".newer", original))
        let exactRecovery = try Data(contentsOf: recovery)
        let s = store()
        let oldRequest = try XCTUnwrap(s.unsupportedSetupReset)
        XCTAssertFalse(s.unsupportedSetupChanged)
        XCTAssertTrue(vault.write(name, replacement))
        let exactReplacement = try Data(contentsOf: file)

        XCTAssertEqual(s.startFresh(unsupported: oldRequest), .changed)
        XCTAssertTrue(s.unsupportedSetupChanged)
        XCTAssertEqual(s.setupReadBlock, .unsupportedDNSRules)
        XCTAssertNil(s.unsupportedSetupReset)
        XCTAssertNil(s.fallbackScope)
        XCTAssertEqual(s.startFresh(unsupported: oldRequest), .changed)
        XCTAssertFalse(s.startFresh())
        await settle()
        XCTAssertEqual(try Data(contentsOf: file), exactReplacement)
        XCTAssertEqual(try Data(contentsOf: recovery), exactRecovery)

        let reopened = store()
        let currentRequest = try XCTUnwrap(reopened.unsupportedSetupReset)
        XCTAssertNotEqual(currentRequest, oldRequest)
        XCTAssertFalse(reopened.unsupportedSetupChanged)
        XCTAssertEqual(reopened.startFresh(unsupported: oldRequest), .changed)
        XCTAssertEqual(reopened.startFresh(unsupported: currentRequest), .started)
        await settle()
        XCTAssertEqual(try Data(contentsOf: recovery), exactReplacement)
    }

    func testSetupReadBlockRetainsExactCompatibilityReason() throws {
        let vault = Sealed(dir: dir, key: { [key] in key.withLock { $0 } })
        XCTAssertTrue(vault.write("setup.bin", Data(#"{"prefs":{"dnsRules":[{}]}}"#.utf8)))
        XCTAssertEqual(store().setupReadBlock, .unsupportedDNSRules)
        XCTAssertTrue(vault.write("setup.bin", Data(#"{"version":11,"prefs":{"dnsRules":[{}]}}"#.utf8)))
        XCTAssertEqual(store().setupReadBlock, .unsupportedDNSRules)
    }

    /// The version check from Setup.init(from:) in 1.4.8, before any policy fields are decoded.
    private struct Format8SetupReader: Decodable {
        private enum CodingKeys: String, CodingKey { case version, home }
        private enum HomeKeys: String, CodingKey { case tailscale }

        let tailscale: Bool

        init(from d: Decoder) throws {
            let c = try d.container(keyedBy: CodingKeys.self)
            let stamp = try? c.decodeIfPresent(Int.self, forKey: .version)
            if let saved = stamp, saved > 8 { throw Setup.Newer(format: saved) }
            if c.contains(.home) {
                let home = try c.nestedContainer(keyedBy: HomeKeys.self, forKey: .home)
                tailscale = try home.saved(.tailscale, false)
            } else {
                tailscale = false
            }
        }
    }

    private func assertFormat8Refuses(_ data: Data, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertThrowsError(try JSONDecoder().decode(Format8SetupReader.self, from: data), file: file, line: line) {
            XCTAssertEqual($0 as? Setup.Newer, .init(format: 11), file: file, line: line)
        }
    }

    func testFirstRouteLessTailnetDNSPublicationSavesForFormat8Reader() async throws {
        let s = store()
        s.update {
            $0.home.tailscale = true
            $0.opts = ["mullvad": ["disguise": "on"]]
        }
        XCTAssertEqual(s.setup.prefs, Prefs())
        XCTAssertEqual(s.setup.tailscaleHostname, "unbraid")
        XCTAssertEqual(s.setup.format, 8)

        let run = try XCTUnwrap(TsDns.Publication.Run(start: 1, watch: 1, credentials: s.tailnetDNSIdentity,
                                                       running: s.setup.home, saved: s.setup.home))
        let empty = #"{"available":true,"controlURL":"https://controlplane.tailscale.com","magicDNSSuffix":"lab.ts.net","routes":[]}"#
        let routed = #"{"available":true,"controlURL":"https://controlplane.tailscale.com","routes":[{"domain":"lab.example","resolvers":[]}]}"#
        var publication = TsDns.Publication()
        func publish(_ report: String) throws {
            let copy = try XCTUnwrap(publication.receive("Running", from: run, current: { (run, s.setup.home) }, read: { report }))
            s.update { $0.home.tsDns = copy.withRoutes }
        }

        let vault = Sealed(dir: dir, key: { [key] in key.withLock { $0 } })
        func assertLegacySave() throws {
            XCTAssertEqual(s.setup.format, 8)
            XCTAssertNil(s.setup.home.tsDns)
            let bytes = try XCTUnwrap(vault.open("setup.bin"))
            let root = try XCTUnwrap(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
            let home = try XCTUnwrap(root["home"] as? [String: Any])
            XCTAssertEqual(root["version"] as? Int, 8)
            XCTAssertNil(home["tsDns"])
            let legacy = try SavedDecoding.$strict.withValue(true) { try JSONDecoder().decode(Format8SetupReader.self, from: bytes) }
            XCTAssertTrue(legacy.tailscale)
        }

        try publish(empty)
        await settle()
        try assertLegacySave()
        try publish(routed)
        await settle()
        XCTAssertEqual(s.setup.format, 11)
        assertFormat8Refuses(try XCTUnwrap(vault.open("setup.bin")))
        try publish(empty)
        await settle()
        try assertLegacySave()
        let reopened = store()
        XCTAssertFalse(reopened.setupStandIn)
        XCTAssertNil(reopened.setup.home.tsDns)
        XCTAssertTrue(reopened.setup.home.tailscale)
    }

    func testTailnetDNSReportWithRoutesSavesLocally() throws {
        let report = #"{"available":true,"controlURL":"https://controlplane.tailscale.com","tailnet":"lab","selfUser":"fixture","routes":[{"domain":"lab.example","resolvers":[]}]}"#
        let confirmed = try XCTUnwrap(TsDns.parse(report))
        let unconfirmed = try XCTUnwrap(TsDns.publish(confirmed, nil, configured: nil, backendState: "NeedsLogin", live: true))
        XCTAssertFalse(unconfirmed.confirmed)
        for copy in [confirmed, unconfirmed] {
            var setup = Setup()
            setup.home.tsDns = copy
            let bytes = try Setup.trustedEncoder(includeProfileSalt: true).encode(setup)
            XCTAssertEqual(setup.format, 11)
            assertFormat8Refuses(bytes)
            XCTAssertEqual(try Setup.trustedDecoder().decode(Setup.self, from: bytes).home.tsDns, setup.home.tsDns)
            XCTAssertThrowsError(try JSONEncoder().encode(setup)) { XCTAssertTrue($0 is Setup.UnsupportedDNSRules) }
        }
    }

    func testTailnetDNSOffStampsAndRoundTrips() throws {
        var setup = Setup()
        setup.opts = ["mullvad": ["disguise": "on"]]
        let encoder = Setup.trustedEncoder(includeProfileSalt: true)
        encoder.outputFormatting = [.sortedKeys]
        let legacy = Data(#"{"apps":{},"defaultRoute":"nl","favorites":[{"country":"United States","countryCode":"US","countryId":228,"provider":"nord"},{"country":"Italy","countryCode":"IT","countryId":106,"provider":"nord"},{"country":"Netherlands","countryCode":"NL","countryId":153,"provider":"nord"}],"home":{"subnets":[],"tailscale":false,"tsSuffixConfirmed":false},"opts":{"mullvad":{"disguise":"on"}},"prefs":{"alwaysOn":false,"customDns":[],"filter":{"apps":{},"direct":false,"directApps":false,"routes":false,"value":""},"killSwitch":false,"killSwitchHome":false,"lan":true,"stats":false,"testAllRoutes":false,"threatProtection":true},"profiles":[],"routes":[{"hue":0,"id":"nl","loc":{"country":"Netherlands","countryCode":"NL","countryId":153,"provider":"nord"}}],"servers":[],"version":8}"#.utf8)
        setup.prefs.testAllRoutes = false
        XCTAssertEqual(try encoder.encode(setup), legacy)
        XCTAssertNoThrow(try JSONDecoder().decode(Format8SetupReader.self, from: legacy))
        XCTAssertTrue(try Setup.trustedDecoder().decode(Setup.self, from: legacy).prefs.tailnetDns)

        var named = setup
        named.localTailscaleName = "synthetic-node"
        let portable = JSONEncoder()
        portable.outputFormatting = [.sortedKeys]
        XCTAssertEqual(try portable.encode(named), legacy)
        let saved = try encoder.encode(named)
        var reset = try Setup.trustedDecoder().decode(Setup.self, from: saved)
        reset.localTailscaleName = nil
        XCTAssertEqual(reset.format, 8)
        XCTAssertEqual(try encoder.encode(reset), legacy)

        for place in 0..<3 {
            var off = setup
            var prefs = off.prefs
            prefs.tailnetDns = false
            if place == 0 { off.prefs = prefs }
            else {
                off.profiles = [Profile(name: "Work", defaultRoute: "nl")]
                off.pendingSwitch = ProfileSwitch(id: UUID(), target: "Work", when: Date(timeIntervalSince1970: 1),
                                                  switched: off.profiles[0],
                                                  beforePrefs: place == 1 ? prefs : nil,
                                                  switchedPrefs: place == 2 ? prefs : nil)
            }
            let bytes = try encoder.encode(off)
            XCTAssertEqual(off.format, 11, "place \(place)")
            assertFormat8Refuses(bytes)
            let read = try Setup.trustedDecoder().decode(Setup.self, from: bytes)
            XCTAssertEqual(read, off)
            XCTAssertEqual(try encoder.encode(read), bytes)
            let forged = Data(String(decoding: bytes, as: UTF8.self)
                .replacingOccurrences(of: #""version":11"#, with: #""version":8"#).utf8)
            XCTAssertThrowsError(try Setup.trustedDecoder().decode(Setup.self, from: forged)) {
                XCTAssertTrue($0 is Setup.UnsupportedDNSRules)
            }
        }
    }

    func testOfflineTailnetDNSRejectsOtherStampsAndMalformedRoutes() throws {
        let snapshot = #"{"controlUrl":"https://controlplane.tailscale.com","tailnet":"","user":"","routes":[{"names":"lab.example","servers":[{"addr":"","tailnet":true,"withExitNode":true}]}]}"#
        func bytes(_ version: Int, _ dns: String) -> Data {
            Data(#"{"version":\#(version),"home":{"tailscale":false,"tsSuffixConfirmed":false,"subnets":[],"tsDns":\#(dns)}}"#.utf8)
        }
        let back = try Setup.readWithLocalRules(bytes(11, snapshot), trusted: false)
        XCTAssertEqual(back.home.tsDns?.confirmed, true)
        XCTAssertEqual(back.home.tsDns?.routes.first?.applies, true)
        XCTAssertEqual(back.home.tsDns?.routes.first?.servers.first?.addr, "")
        XCTAssertEqual(back.home.tsDns?.routes.first?.servers.first?.useWithExitNode, true)
        XCTAssertThrowsError(try Setup.readWithLocalRules(bytes(8, snapshot), trusted: false)) {
            XCTAssertTrue($0 is Setup.UnsupportedDNSRules)
        }
        XCTAssertThrowsError(try Setup.readWithLocalRules(bytes(11, snapshot.replacingOccurrences(of: "true", with: "null")), trusted: false))
        let empty = snapshot.replacingOccurrences(of: #"{"names":"lab.example","servers":[{"addr":"","tailnet":true,"withExitNode":true}]}"#, with: "")
        let legacyEmpty = try Setup.readWithLocalRules(bytes(11, empty), trusted: false)
        XCTAssertNil(legacyEmpty.home.tsDns)
        let rewritten = try Setup.localRulesEncoder(trusted: false).encode(legacyEmpty)
        XCTAssertNoThrow(try JSONDecoder().decode(Format8SetupReader.self, from: rewritten))
        XCTAssertNil(try Setup.readWithLocalRules(rewritten, trusted: false).home.tsDns)
    }

    /// Legacy bytes are stable across the ordinary, trusted and explicit portable codecs.
    func testEmptyLocalRulesKeepTodaysBytes() throws {
        var prefs = Prefs()
        prefs.testAllRoutes = false
        let sorted = JSONEncoder()
        sorted.outputFormatting = [.sortedKeys]
        // Today's saved preferences, written out by hand: a new field must not change them.
        let golden = #"{"alwaysOn":false,"customDns":[],"filter":{"apps":{},"direct":false,"directApps":false,"routes":false,"value":""},"#
            + #""killSwitch":false,"killSwitchHome":false,"lan":true,"stats":false,"testAllRoutes":false,"threatProtection":true}"#
        XCTAssertEqual(String(decoding: try sorted.encode(prefs), as: UTF8.self), golden)
        let offlineSorted = Setup.localRulesEncoder(trusted: false)
        offlineSorted.outputFormatting = [.sortedKeys]
        XCTAssertEqual(String(decoding: try offlineSorted.encode(prefs), as: UTF8.self), golden)

        var s = Setup()
        s.apps = ["com.a": DIRECT]
        s.sites = ["example.com": BLOCK]
        s.profiles = [Profile(name: "Work", defaultRoute: DIRECT)]
        s.profileSalt = "6F1A2B3C-0000-4000-8000-000000000001"
        s.prefs = prefs
        s.pendingSwitch = ProfileSwitch(id: UUID(uuidString: "6F1A2B3C-0000-4000-8000-000000000002")!, target: "Work", when: Date(timeIntervalSince1970: 1),
                                        switched: Profile(name: "Work", defaultRoute: DIRECT), beforePrefs: prefs, switchedPrefs: prefs)
        XCTAssertEqual(s.format, 2)
        // This setup as the build at 4a59831 (before local rules) wrote it, recorded from that build, keys sorted: the
        // trusted store projection, then the portable one.
        let trustedGolden = #"{"apps":{"com.a":"direct"},"defaultRoute":"nl","favorites":[{"country":"United States","countryCode":"US","countryId":228,"provider":"nord"},{"country":"Italy","countryCode":"IT","countryId":106,"provider":"nord"},{"country":"Netherlands","countryCode":"NL","countryId":153,"provider":"nord"}],"home":{"subnets":[],"tailscale":false,"tsSuffixConfirmed":false},"opts":{},"pendingSwitch":{"beforePrefs":{"alwaysOn":false,"customDns":[],"filter":{"apps":{},"direct":false,"directApps":false,"routes":false,"value":""},"killSwitch":false,"killSwitchHome":false,"lan":true,"stats":false,"testAllRoutes":false,"threatProtection":true},"id":"6F1A2B3C-0000-4000-8000-000000000002","switched":{"apps":{},"defaultRoute":"direct","name":"Work"},"switchedPrefs":{"alwaysOn":false,"customDns":[],"filter":{"apps":{},"direct":false,"directApps":false,"routes":false,"value":""},"killSwitch":false,"killSwitchHome":false,"lan":true,"stats":false,"testAllRoutes":false,"threatProtection":true},"target":"Work","when":-978307199},"prefs":{"alwaysOn":false,"customDns":[],"filter":{"apps":{},"direct":false,"directApps":false,"routes":false,"value":""},"killSwitch":false,"killSwitchHome":false,"lan":true,"stats":false,"testAllRoutes":false,"threatProtection":true},"profileSalt":"6F1A2B3C-0000-4000-8000-000000000001","profiles":[{"apps":{},"defaultRoute":"direct","name":"Work"}],"routes":[{"hue":0,"id":"nl","loc":{"country":"Netherlands","countryCode":"NL","countryId":153,"provider":"nord"}}],"servers":[],"sites":{"example.com":"block"},"version":2}"#
        let plainGolden = #"{"apps":{"com.a":"direct"},"defaultRoute":"nl","favorites":[{"country":"United States","countryCode":"US","countryId":228,"provider":"nord"},{"country":"Italy","countryCode":"IT","countryId":106,"provider":"nord"},{"country":"Netherlands","countryCode":"NL","countryId":153,"provider":"nord"}],"home":{"subnets":[],"tailscale":false,"tsSuffixConfirmed":false},"opts":{},"pendingSwitch":{"beforePrefs":{"alwaysOn":false,"customDns":[],"filter":{"apps":{},"direct":false,"directApps":false,"routes":false,"value":""},"killSwitch":false,"killSwitchHome":false,"lan":true,"stats":false,"testAllRoutes":false,"threatProtection":true},"id":"6F1A2B3C-0000-4000-8000-000000000002","switched":{"apps":{},"defaultRoute":"direct","name":"Work"},"switchedPrefs":{"alwaysOn":false,"customDns":[],"filter":{"apps":{},"direct":false,"directApps":false,"routes":false,"value":""},"killSwitch":false,"killSwitchHome":false,"lan":true,"stats":false,"testAllRoutes":false,"threatProtection":true},"target":"Work","when":-978307199},"prefs":{"alwaysOn":false,"customDns":[],"filter":{"apps":{},"direct":false,"directApps":false,"routes":false,"value":""},"killSwitch":false,"killSwitchHome":false,"lan":true,"stats":false,"testAllRoutes":false,"threatProtection":true},"profiles":[{"apps":{},"defaultRoute":"direct","name":"Work"}],"routes":[{"hue":0,"id":"nl","loc":{"country":"Netherlands","countryCode":"NL","countryId":153,"provider":"nord"}}],"servers":[],"sites":{"example.com":"block"},"version":2}"#
        for (encoder, golden) in [(Setup.trustedEncoder(includeProfileSalt: true), trustedGolden), (Setup.localRulesEncoder(trusted: true), trustedGolden),
                                  (JSONEncoder(), plainGolden), (Setup.localRulesEncoder(trusted: false), plainGolden)] {
            encoder.outputFormatting = [.sortedKeys]
            XCTAssertEqual(String(decoding: try encoder.encode(s), as: UTF8.self), golden)
        }
    }

    func testLocalRulesInPendingPrefsStampFormat11() throws {
        for before in [true, false] {
            var s = Setup(), prefs = Prefs()
            s.profiles = [Profile(name: "Work", defaultRoute: "nl")]
            prefs.dnsRules = [DnsRule(names: "lab.example", server: "192.168.178.53", via: .wireGuard)]
            s.pendingSwitch = ProfileSwitch(id: UUID(), target: "Work", when: Date(timeIntervalSince1970: 1),
                                            switched: s.profiles[0], beforePrefs: before ? prefs : nil,
                                            switchedPrefs: before ? nil : prefs)
            XCTAssertEqual(s.format, 11)
            XCTAssertThrowsError(try JSONEncoder().encode(s))
            let bytes = try Setup.trustedEncoder().encode(s)
            assertFormat8Refuses(bytes)
            XCTAssertEqual(try Setup.trustedDecoder().decode(Setup.self, from: bytes), s)
        }
    }

    func testLocalRulesSetupRoundTripsThroughStore() throws {
        let vault = Sealed(dir: dir, key: { [key] in key.withLock { $0 } })
        var s = Setup()
        s.apps = ["com.a": DIRECT]
        s.prefs.killLevel = .home
        s.prefs.dnsRules = [DnsRule(names: "lab.example", server: "192.168.178.53", via: .wireGuard),
                            DnsRule(names: "lan", server: "10.0.0.53", via: .tailscale)]
        s.profileSalt = UUID().uuidString
        let bytes = try Setup.trustedEncoder(includeProfileSalt: true).encode(s)
        let stamp = try XCTUnwrap(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
        XCTAssertEqual(stamp["version"] as? Int, 11)
        XCTAssertTrue(vault.write("setup.bin", bytes))
        let original = try Data(contentsOf: dir.appending(path: "setup.bin"))

        XCTAssertNil(original.range(of: Data("lab.example".utf8)))
        let sealed = try XCTUnwrap(vault.read("setup.bin"))
        assertFormat8Refuses(sealed)
        let opened = store()
        XCTAssertNil(opened.setupReadBlock)
        XCTAssertEqual(opened.setup, s)
        XCTAssertEqual(opened.setup.profileSalt, s.profileSalt)

        // Formats 9 and 10 are never taken as 11, and nothing above 11 is read.
        for version in [9, 10, 12] {
            var tree = stamp
            tree["version"] = version
            let other = try JSONSerialization.data(withJSONObject: tree)
            XCTAssertThrowsError(try Setup.readWithLocalRules(other, trusted: true)) { XCTAssertEqual($0 as? Setup.Newer, Setup.Newer(format: version)) }
        }
    }

    /// The offline codec writes only what it reads back: invalid, repeated or too many rules are refused on encode, in
    /// the setup's prefs and a pending switch's alike; and a stamp of 11 with no rules is inconsistent, never read as an
    /// older setup.
    func testTheOfflineCodecWritesAndReadsOnlyConsistentRules() throws {
        let good = DnsRule(names: "lab.example", server: "192.168.178.53", via: .wireGuard)
        let bad: [[DnsRule]] = [
            [good, good],
            [DnsRule(names: "Lab.Example", server: good.server, via: .wireGuard)],
            [DnsRule(names: "lab.example", server: "127.0.0.1", via: .wireGuard)],
            [DnsRule(names: "printer.ts.net", server: good.server, via: .tailscale)],
            (0...DnsRules.max).map { DnsRule(names: "n\($0).example", server: good.server, via: .wireGuard) },
        ]
        for (n, rules) in bad.enumerated() {
            var s = Setup()
            s.prefs.dnsRules = rules
            XCTAssertThrowsError(try Setup.localRulesEncoder(trusted: true).encode(s), "prefs \(n)")
            XCTAssertThrowsError(try Setup.localRulesEncoder(trusted: false).encode(s), "plain \(n)")
            var pending = Setup(), prefs = Prefs()
            prefs.dnsRules = rules
            pending.pendingSwitch = ProfileSwitch(id: UUID(), target: "Work", when: Date(timeIntervalSince1970: 1),
                                                  switched: Profile(name: "Work", defaultRoute: DIRECT), switchedPrefs: prefs)
            XCTAssertThrowsError(try Setup.localRulesEncoder(trusted: true).encode(pending), "pending \(n)")
        }
        var ok = Setup()
        ok.prefs.dnsRules = [good]
        XCTAssertEqual(try Setup.readWithLocalRules(try Setup.localRulesEncoder(trusted: true).encode(ok), trusted: true), ok)

        // Stamped 11 without a rule anywhere: inconsistent, refused.
        var tree = try XCTUnwrap(JSONSerialization.jsonObject(with: try Setup.localRulesEncoder(trusted: true).encode(ok)) as? [String: Any])
        var prefs = try XCTUnwrap(tree["prefs"] as? [String: Any])
        prefs["dnsRules"] = nil
        tree["prefs"] = prefs
        XCTAssertThrowsError(try Setup.readWithLocalRules(try JSONSerialization.data(withJSONObject: tree), trusted: true))
        prefs["dnsRules"] = [Any]()
        tree["prefs"] = prefs
        XCTAssertThrowsError(try Setup.readWithLocalRules(try JSONSerialization.data(withJSONObject: tree), trusted: true))
    }

    /// A setup that won't encode (invalid local DNS rules) has no digest: the pause baseline already there stays, and
    /// two such setups never share a fingerprint.
    func testASetupThatWontEncodeLeavesThePauseBaseline() async throws {
        let vault = Sealed(dir: dir, key: { [key] in key.withLock { $0 } })
        let setup = Setup(routes: [Route(id: "main", loc: Location(provider: "mullvad"))], defaultRoute: "main")
        XCTAssertTrue(Running.pauseBaseline(setup, vault: vault))
        let before = await Running.pauseBaseline(vault: vault)
        XCTAssertNotNil(before)
        var ruled = setup, other = setup
        let rule = DnsRule(names: "lab.example", server: "192.168.178.53", via: .wireGuard)
        ruled.prefs.dnsRules = [rule, rule]
        other.prefs.dnsRules = [DnsRule(names: "Lab.example", server: "10.0.0.53", via: .tailscale)]
        XCTAssertNil(Running.digest(ruled) as String?)
        XCTAssertNil(Running.digest(other) as String?)
        XCTAssertFalse(Running.pauseBaseline(ruled, vault: vault))
        let after = await Running.pauseBaseline(vault: vault)
        XCTAssertEqual(after, before)
    }

    /// A record whose setup won't encode (invalid local DNS rules) is a failed write: the sealed record written before
    /// stays as it was, never deleted for it.
    func testASealedRecordThatWontEncodeLeavesTheOldOne() async throws {
        let s = await signedIn()
        let key = key
        let vault = Sealed(dir: dir, key: { key.withLock { $0 } })
        let setup = Setup(routes: [Route(id: "main", loc: Location(provider: "mullvad"))], defaultRoute: "main")
        Running.sealed(setup, store: s, vault: vault)
        await settle()
        let original = try Data(contentsOf: dir.appending(path: "sealed.bin"))
        var ruled = setup
        let rule = DnsRule(names: "lab.example", server: "192.168.178.53", via: .wireGuard)
        ruled.prefs.dnsRules = [rule, rule]
        Running.sealed(ruled, store: s, vault: vault)
        await settle()
        XCTAssertTrue(exists("sealed.bin"))
        XCTAssertEqual(try Data(contentsOf: dir.appending(path: "sealed.bin")), original)
        let back = await Running.sealed(store: s, vault: vault)
        XCTAssertEqual(back, setup)
    }

    /// Held at launch (keychain locked), then found newer once the key answers: flagged, not copied, not replaced.
    func testANewerSetupFoundAfterUnlockIsFlagged() async throws {
        let vault = Sealed(dir: dir, key: { [key] in key.withLock { $0 } })
        XCTAssertTrue(vault.write("setup.bin", Data(#"{"version":99,"routes":[],"defaultRoute":"DIRECT","apps":{}}"#.utf8)))
        let original = try Data(contentsOf: dir.appending(path: "setup.bin"))
        let real = key.withLock { $0 }
        key.withLock { $0 = nil }
        let locked = store()
        XCTAssertTrue(locked.isHeld)
        XCTAssertFalse(locked.newerSetup)
        key.withLock { $0 = real }
        locked.update { $0.apps["a"] = DIRECT }
        await settle()
        XCTAssertFalse(locked.isHeld)
        XCTAssertTrue(locked.newerSetup)
        XCTAssertTrue(locked.unsaved)
        XCTAssertEqual(try Data(contentsOf: dir.appending(path: "setup.bin")), original)
        XCTAssertFalse(exists("setup.bin.bad"))
    }

    /// The current format, and a damaged file, load exactly as before: no flag, and a damaged one is kept as ".bad".
    func testCurrentAndDamagedSetupsAreNotNewer() async throws {
        let vault = Sealed(dir: dir, key: { [key] in key.withLock { $0 } })
        var current = Setup(); current.sites = ["example.com": DIRECT]
        XCTAssertTrue(vault.write("setup.bin", try JSONEncoder().encode(current)))
        let s = store()
        XCTAssertFalse(s.newerSetup)
        XCTAssertEqual(s.setup.sites, ["example.com": DIRECT])
        s.update { $0.apps["a"] = DIRECT }
        await settle()
        XCTAssertFalse(s.unsaved)
        XCTAssertEqual(store().setup.apps["a"], DIRECT)
        try Data("not sealed".utf8).write(to: dir.appending(path: "setup.bin"))
        let damaged = store()
        XCTAssertFalse(damaged.newerSetup)
        XCTAssertTrue(exists("setup.bin.bad"))
        damaged.update { $0.apps["b"] = DIRECT }
        await settle()
        XCTAssertFalse(damaged.unsaved)
        XCTAssertEqual(store().setup.apps["b"], DIRECT)
        // A version number that isn't one is no number: the file reads as it is.
        XCTAssertTrue(vault.write("setup.bin", Data(#"{"version":"x","routes":[],"defaultRoute":"DIRECT","apps":{"c":"DIRECT"}}"#.utf8)))
        XCTAssertFalse(store().newerSetup)
    }

    /// A change made while held is reported unsaved, even if an earlier warning was dismissed.
    func testAChangeWhileHeldIsReportedEvenAfterADismissal() async throws {
        _ = await signedIn()
        key.withLock { $0 = nil }
        let locked = store()
        locked.unsavedDismissed = true
        locked.account("ivpn", "B")
        XCTAssertTrue(locked.unsaved)
        XCTAssertFalse(locked.unsavedDismissed)
    }

    func testLastSignOutRemovesBadCopiesWithoutDeletingOtherFiles() async throws {
        let s = await signedIn()
        await s.forgetBadCopies()
        for name in Store.credentialFiles where name.hasSuffix(".bad") { XCTAssertFalse(exists(name), name) }
        XCTAssertTrue(exists("accounts.bin"))
        XCTAssertTrue(exists("setup.bin"))
    }

    func testSaveAcknowledgementRequiresItsOwnSuccessfulWrite() async throws {
        let s = store()
        let done = expectation(description: "saved")
        s.update { $0.home.tsAuthKey = "secret" }
        s.confirmSetup { ok in XCTAssertTrue(ok); done.fulfill() }
        await fulfillment(of: [done], timeout: 5)
        XCTAssertEqual(store().setup.home.tsAuthKey, "secret")

        try readOnly(true)
        let failed = expectation(description: "failed")
        s.update { $0.home.tsAuthKey = "other" }
        s.confirmSetup { ok in XCTAssertFalse(ok); failed.fulfill() }
        await fulfillment(of: [failed], timeout: 5)
        XCTAssertTrue(s.unsaved)
    }

    func testCleanupWaitsForSuccessfulRetryAndItsOwnFile() async throws {
        let s = store()
        let clipboard = Mutex("secret")
        // A setup in use: the first sign-in on a new one writes the setup as well.
        s.update { $0.defaultRoute = DIRECT }
        await settle()
        try readOnly(true)
        s.update { $0.home.tsAuthKey = "secret" }
        s.afterSave("setup") { clipboard.withLock { value in if clipboardContains(value, secret: "secret") { value = "" } } }
        s.confirmSetup { _ in }
        await settle()
        XCTAssertEqual(clipboard.withLock { $0 }, "secret")
        try readOnly(false)
        s.account("other", "account")
        await settle()
        XCTAssertEqual(clipboard.withLock { $0 }, "secret")
        s.retrySave()
        await settle()
        XCTAssertEqual(clipboard.withLock { $0 }, "")
    }

    func testCleanupDoesNotClearReplacedClipboardOrSurviveForget() async throws {
        let s = store()
        let clipboard = Mutex("replacement")
        try readOnly(true)
        s.afterSave("accounts") { clipboard.withLock { value in if clipboardContains(value, secret: "secret") { value = "" } } }
        s.account("p", "secret")
        await settle()
        try readOnly(false)
        s.retrySave()
        await settle()
        XCTAssertEqual(clipboard.withLock { $0 }, "replacement")
        s.afterSave("accounts") { clipboard.withLock { $0 = "cleared" } }
        _ = await s.forgetAll()
        s.account("p", "new")
        await settle()
        XCTAssertEqual(clipboard.withLock { $0 }, "replacement")
    }

    func testFailedSaveLeavesClipboardValueAlone() async throws {
        let s = store()
        let clipboard = Mutex("secret")
        try readOnly(true)
        s.update { $0.home.tsAuthKey = "secret" }
        let done = expectation(description: "failed")
        s.confirmSetup { ok in
            if ok { clipboard.withLock { value in if clipboardContains(value, secret: "secret") { value = "" } } }
            done.fulfill()
        }
        await fulfillment(of: [done], timeout: 5)
        XCTAssertEqual(clipboard.withLock { $0 }, "secret")
    }

    /// Every write holds the whole setup: once a newer one is on disk, an older change it replaced is settled too, so a
    /// secret pasted for it can leave the clipboard.
    func testNewerWriteSettlesOlderChange() async throws {
        let s = store()
        let release = DispatchSemaphore(value: 0)
        FileWork.shared.submit { release.wait() }
        let old = expectation(description: "old")
        let new = expectation(description: "new")
        s.update { $0.home.tsAuthKey = "old" }
        s.confirmSetup { ok in XCTAssertTrue(ok); old.fulfill() }
        s.update { $0.home.tsAuthKey = "new" }
        s.confirmSetup { ok in XCTAssertTrue(ok); new.fulfill() }
        release.signal()
        await fulfillment(of: [old, new], timeout: 5)
    }

    func testHeldWriteIsNotAcknowledged() async throws {
        _ = await signedIn()
        key.withLock { $0 = nil }
        let s = store()
        s.update { $0.home.tsAuthKey = "secret" }
        let done = expectation(description: "held")
        s.confirmSetup { ok in XCTAssertFalse(ok); done.fulfill() }
        await fulfillment(of: [done], timeout: 5)
        XCTAssertTrue(s.unsaved)
    }

    /// A last sign-out that can't be written stays visible and comes back after a restart: reported, with Retry.
    func testAFailedSignOutWriteIsReportedAndRetried() async throws {
        let s = await signedIn()
        try readOnly(true)
        s.account("mullvad", nil)
        await settle()
        XCTAssertTrue(s.unsaved)
        XCTAssertTrue(s.accounts.isEmpty)
        try readOnly(false)
        s.retrySave()
        await settle()
        XCTAssertFalse(s.unsaved)
        XCTAssertTrue(store().accounts.isEmpty)
    }

    /// A takeover tells a record the keychain can't open yet (wait) from none to go by (no file, a damaged one, one
    /// awaiting deletion), and reads the account fingerprints back; an older version's record has none.
    func testTheRunningRecordAsATakeoverReadsIt() async throws {
        let s = await signedIn()
        let key = key
        let vault = Sealed(dir: dir, key: { key.withLock { $0 } })
        try? FileManager.default.removeItem(at: dir.appending(path: "running.bin"))
        func read() async -> String {
            switch await Running.read(store: s, vault: vault) {
            case .locked: "locked"
            case .none: "none"
            case .record(let r): "record \(r.accounts?.sorted { $0.key < $1.key }.map(\.value) ?? ["legacy"])"
            }
        }
        var r = await read()
        XCTAssertEqual(r, "none")
        let setup = Setup(routes: [Route(id: "main", loc: Location(provider: "mullvad"))], defaultRoute: "main")
        Running.save(.init(setup: setup, links: cached, accounts: Running.fingerprints(["mullvad": "A"])), store: s, vault: vault)
        await settle()
        r = await read()
        XCTAssertEqual(r, "record [\"\(Running.fingerprint("A"))\"]")
        // The keychain doesn't answer: a record that exists is waited for, no record is none.
        let saved = key.withLock { k in defer { k = nil }; return k }
        r = await read()
        XCTAssertEqual(r, "locked")
        try FileManager.default.moveItem(at: dir.appending(path: "running.bin"), to: dir.appending(path: "running.keep"))
        r = await read()
        XCTAssertEqual(r, "none")
        try FileManager.default.moveItem(at: dir.appending(path: "running.keep"), to: dir.appending(path: "running.bin"))
        key.withLock { $0 = saved }
        r = await read()
        XCTAssertTrue(r.hasPrefix("record"))
        // An older version's record (no fingerprints) still reads.
        struct Old: Encodable { var setup: Setup; var links: [String: Link] }
        XCTAssertTrue(vault.write("running.bin", try JSONEncoder().encode(Old(setup: setup, links: cached))))
        r = await read()
        XCTAssertEqual(r, "record [\"legacy\"]")
        // Damaged with the key there: nothing to go by, not a wait.
        try Data("damaged".utf8).write(to: dir.appending(path: "running.bin"))
        r = await read()
        XCTAssertEqual(r, "none")
        // Awaiting deletion: never read back.
        Running.save(.init(setup: setup, links: cached, accounts: [:]), store: s, vault: vault)
        await settle()
        try readOnly(true)
        _ = await s.forgetAll()
        XCTAssertTrue(s.awaitsDeletion("running.bin"))
        r = await read()
        XCTAssertEqual(r, "none")
        try readOnly(false)
    }
    func testSuccessfulRunningWriteClearsTheSessionTaint() async throws {
        let s = store(), key = key
        let vault = Sealed(dir: dir, key: { key.withLock { $0 } })
        let marked = await Running.taint(vault: vault)
        XCTAssertTrue(marked)
        Running.save(.init(setup: Setup(), links: [:]), store: s, vault: vault)
        await settle()
        let tainted = await Running.tainted(vault: vault)
        XCTAssertFalse(tainted)
        XCTAssertFalse(exists("running-tainted"))
    }

    func testDeletionAndFailedRunningWritesDoNotClearTaint() async throws {
        let s = store(), key = key
        let vault = Sealed(dir: dir, key: { key.withLock { $0 } })
        var saved = 0
        _ = await Running.taint(vault: vault)
        Running.save(nil, store: s, vault: vault) { saved += 1 }
        await settle()
        var tainted = await Running.tainted(vault: vault)
        XCTAssertTrue(tainted)
        let heldKey = key.withLock { k in defer { k = nil }; return k }
        Running.save(.init(setup: Setup(), links: [:]), store: s, vault: vault) { saved += 1 }
        await settle()
        tainted = await Running.tainted(vault: vault)
        XCTAssertTrue(tainted)
        key.withLock { $0 = heldKey }
        var invalid = Setup()
        invalid.pendingSwitch = ProfileSwitch(id: UUID(), target: "bad", when: Date(timeIntervalSince1970: .infinity),
                                              switched: Profile(name: "bad", defaultRoute: DIRECT))
        Running.save(.init(setup: invalid, links: [:]), store: s, vault: vault) { saved += 1 }
        await settle()
        tainted = await Running.tainted(vault: vault)
        XCTAssertTrue(tainted, "an encoding failure is not a successful non-nil write")
        XCTAssertEqual(saved, 0, "deletions and failures must not trigger settlement as a fresh save")
        Running.save(.init(setup: Setup(), links: [:]), store: s, vault: vault) { saved += 1 }
        await settle()
        XCTAssertEqual(saved, 1)
    }

    func testAnOlderWriteCannotClearANewerSessionTaint() async throws {
        let s = store(), key = key
        let vault = Sealed(dir: dir, key: { key.withLock { $0 } })
        Running.save(.init(setup: Setup(), links: [:]), store: s, vault: vault)
        // No yield between submitting the write and setting the new in-memory taint.
        _ = await Running.taint(vault: vault)
        await settle()
        // Exercise the in-memory fence independently of the disk marker.
        try FileManager.default.removeItem(at: dir.appending(path: "running-tainted"))
        let tainted = await Running.tainted(vault: vault)
        XCTAssertTrue(tainted)
        Running.save(.init(setup: Setup(), links: [:]), store: s, vault: vault)
        await settle()
    }

    private func pruningRecord() -> Running.State {
        let link = cached.values.first!
        guard case .wg(_, let peer, _, _) = link else { preconditionFailure() }
        let setup = Setup(routes: [Route(id: "a", loc: Location(provider: "mullvad")),
                                   Route(id: "b", loc: Location(provider: "mullvad")),
                                   Route(id: "other", loc: Location(provider: "ivpn")),
                                   Route(id: "own", wg: peer)], defaultRoute: "a")
        return .init(setup: setup, links: ["a": link, "b": link, "other": link, "own": link],
                     accounts: Running.fingerprints(["mullvad": "A", "ivpn": "B"]))
    }

    func testPruningRemovesOnlyTheSignedOutProvidersLinksAndFingerprint() throws {
        let record = pruningRecord()
        let pruned = Running.pruning(record, provider: "mullvad", account: Running.fingerprint("A"))
        XCTAssertEqual(Set(pruned.links.keys), ["other", "own"])
        XCTAssertEqual(pruned.accounts, Running.fingerprints(["ivpn": "B"]))
        XCTAssertEqual(pruned.setup, record.setup)
        XCTAssertEqual(Running.digest(pruned.setup), Running.digest(record.setup))
        let newer = Running.pruning(record, provider: "mullvad", account: Running.fingerprint("old account"))
        XCTAssertEqual(newer.links, record.links)
        XCTAssertEqual(newer.accounts, record.accounts)
        struct Old: Encodable { var setup: Setup; var links: [String: Link] }
        let old = try JSONDecoder().decode(Running.State.self, from: JSONEncoder().encode(Old(setup: record.setup, links: record.links)))
        let legacy = Running.pruning(old, provider: "mullvad", account: Running.fingerprint("A"))
        XCTAssertNil(legacy.accounts)
        XCTAssertEqual(legacy.links, pruned.links)
    }

    func testRunningPruneIsSerializedWithSavesAndCanRetryAFailedWrite() async throws {
        let s = store(), key = key
        let vault = Sealed(dir: dir, key: { key.withLock { $0 } })
        let record = pruningRecord()
        Running.save(record, store: s, vault: vault)
        await settle()
        try readOnly(true)
        var pruned = await Running.prune("mullvad", account: Running.fingerprint("A"), store: s, vault: vault)
        XCTAssertFalse(pruned)
        var back = await Running.load(store: s, vault: vault)
        XCTAssertEqual(back?.links, record.links)
        try readOnly(false)
        pruned = await Running.prune("mullvad", account: Running.fingerprint("A"), store: s, vault: vault)
        XCTAssertTrue(pruned)
        back = await Running.load(store: s, vault: vault)
        XCTAssertEqual(Set(back?.links.keys ?? [:].keys), ["other", "own"])
        XCTAssertEqual(back?.setup, record.setup)
        // A queued newer write is read within the prune's file-queue turn, not overwritten by an earlier snapshot.
        var newer = record
        newer.accounts?["mullvad"] = Running.fingerprint("new")
        Running.save(newer, store: s, vault: vault)
        pruned = await Running.prune("mullvad", account: Running.fingerprint("A"), store: s, vault: vault)
        XCTAssertTrue(pruned)
        back = await Running.load(store: s, vault: vault)
        XCTAssertEqual(back?.accounts, newer.accounts)
        XCTAssertEqual(back?.links, newer.links)
    }

    func testUnknownSignOutKeepsOnlyCurrentAccountsPerProvider() {
        let record = pruningRecord()
        let current = Running.fingerprints(["mullvad": "A", "ivpn": "new B"])
        let pruned = Running.pruning(record, provider: "", account: nil, current: current)
        XCTAssertEqual(Set(pruned.links.keys), ["a", "b", "own"])
        XCTAssertEqual(pruned.accounts, Running.fingerprints(["mullvad": "A"]))
        XCTAssertEqual(pruned.setup, record.setup)
        let signedOut = Running.pruning(record, provider: "", account: nil, current: [:])
        XCTAssertEqual(Set(signedOut.links.keys), ["own"])
        XCTAssertEqual(signedOut.accounts, [:])
        let known = Running.pruning(record, provider: "mullvad", account: Running.fingerprint("A"), current: current)
        XCTAssertEqual(Set(known.links.keys), ["other", "own"], "a known sign-out still removes its own account")
    }

    func testUnknownSignOutPrunesOldRecordsWithoutFingerprints() throws {
        struct Old: Encodable { var setup: Setup; var links: [String: Link] }
        let record = pruningRecord()
        let old = try JSONDecoder().decode(Running.State.self, from: JSONEncoder().encode(Old(setup: record.setup, links: record.links)))
        let pruned = Running.pruning(old, provider: "", account: nil, current: record.accounts!)
        XCTAssertEqual(Set(pruned.links.keys), ["own"])
        XCTAssertNil(pruned.accounts)
        XCTAssertEqual(pruned.setup, record.setup)
    }

    func testUnknownSignOutAfterFreshSaveKeepsSignedInProviders() async throws {
        let s = store(), key = key
        let vault = Sealed(dir: dir, key: { key.withLock { $0 } })
        let record = pruningRecord()
        s.account("mullvad", "A")
        s.account("ivpn", "B")
        // The retry reads a record queued after the sign-out, using the store's current accounts.
        for provider in ["", "mullvad"] {
            Running.save(record, store: s, vault: vault)
            let pruned = await Running.prune(provider, account: nil, store: s, vault: vault)
            XCTAssertTrue(pruned)
            let back = await Running.load(store: s, vault: vault)
            XCTAssertEqual(back?.links, record.links)
            XCTAssertEqual(back?.accounts, record.accounts)
        }
    }

    func testFreshRunningSaveCanImmediatelySettleTaintedDebt() async throws {
        let s = store(), key = key
        let vault = Sealed(dir: dir, key: { key.withLock { $0 } })
        _ = await Running.taint(vault: vault)
        let pruned: Bool = await withCheckedContinuation { done in
            Running.save(pruningRecord(), store: s, vault: vault) {
                Task { done.resume(returning: await Running.prune("mullvad", account: nil, store: s, vault: vault)) }
            }
        }
        XCTAssertTrue(pruned)
        let back = await Running.load(store: s, vault: vault)
        XCTAssertEqual(Set(back?.links.keys ?? [:].keys), ["other", "own"])
    }

    func testRunningPruneDefersWhileTaintedAndDoesNotResurrectADeletedRecord() async throws {
        let s = store(), key = key
        let vault = Sealed(dir: dir, key: { key.withLock { $0 } })
        let record = pruningRecord()
        Running.save(record, store: s, vault: vault)
        await settle()
        _ = await Running.taint(vault: vault)
        var pruned = await Running.prune("mullvad", account: nil, store: s, vault: vault)
        XCTAssertFalse(pruned)
        let back = await Running.load(store: s, vault: vault)
        XCTAssertEqual(back?.links, record.links)
        Running.save(nil, store: s, vault: vault)
        pruned = await Running.prune("mullvad", account: nil, store: s, vault: vault)
        XCTAssertTrue(pruned)
        XCTAssertFalse(exists("running.bin"))
        let tainted = await Running.tainted(vault: vault)
        XCTAssertTrue(tainted, "absence settles the debt without clearing the taint fence")
        Running.save(record, store: s, vault: vault)
        await settle()
    }


    /// A Sign Out of Everything interrupted by a quit is recognised at launch as the full deletion, which also owes the
    /// keychain's proxy passwords; a single provider's pending files are not.
    func testOnlyTheFullPendingDeletionCountsAsSignOutOfEverything() {
        XCTAssertTrue(Store.isFullDeletion(Set(Store.credentialFiles)))
        XCTAssertFalse(Store.isFullDeletion([]))
        XCTAssertFalse(Store.isFullDeletion(["links.bin"]))
    }
}
