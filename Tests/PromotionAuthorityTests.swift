import CryptoKit
import Darwin
import Foundation
import Synchronization
import XCTest

final class PromotionAuthorityTests: XCTestCase {
    func testTwoFreshContendersYieldOneWinner() throws {
        let fixture = try Fixture()
        defer { fixture.cleanUp() }
        let baseline = fixture.record()
        let baselineSeal = try XCTUnwrap(SealedPolicy.encodePublished(fixture.baseSeal, record: baseline))
        XCTAssertTrue(fixture.vault.write("config", baselineSeal))
        let predecessor = try fixture.snapshot()
        let intent = try fixture.beginIntent()
        let record = fixture.record(after: baseline.id)
        let first = try fixture.prepare(record: record, intent: intent)
        let second = try fixture.prepare(record: record, intent: intent)
        XCTAssertEqual(first.permit, second.permit)
        XCTAssertEqual(fixture.lock.prepare(first.permit), .entered(true))
        let attempts = [first, second]
        let handoffs = try attempts.map { _ in try fixture.handoff() }
        let outcomes = Mutex<[PromotionAuthority.PublishOutcome]>([])

        DispatchQueue.concurrentPerform(iterations: attempts.count) { index in
            let outcome = fixture.publish(attempts[index], using: handoffs[index])
            outcomes.withLock { $0.append(outcome) }
        }

        let results = outcomes.withLock { $0 }
        XCTAssertEqual(results.filter { $0 == .published }.count, 1)
        XCTAssertEqual(results.filter { $0 == .refused }.count, 1)
        let sealed = try fixture.snapshot()
        XCTAssertEqual(SealedPolicy.decodeWithPublication(sealed.plaintext)?.publication, .published(record))
        XCTAssertNotEqual(sealed.ciphertext, predecessor.ciphertext)
    }

    func testWithdrawalDefeatsSameGenerationReplay() throws {
        let fixture = try Fixture()
        defer { fixture.cleanUp() }
        let predecessor = try fixture.snapshot()
        let intent = try fixture.beginIntent()
        let record = fixture.record()
        let pending = try fixture.prepare(record: record, intent: intent)
        let handoff = try fixture.handoff()
        XCTAssertEqual(fixture.lock.prepare(pending.permit), .entered(true))

        // Keep the prepared intent intact to exercise the seal comparison independently.
        let withdrawn = try XCTUnwrap(SealedPolicy.withdrawPublication(predecessor.plaintext))
        XCTAssertTrue(fixture.vault.replace("config", with: withdrawn) { rename in
            fixture.lock.publish(pending.permit, using: handoff, checking: {
                fixture.vault.contains(predecessor, named: "config")
            }, rename: rename) == .entered(true)
        })
        let current = try fixture.snapshot()
        guard case .withdrawn(let namespace)? = SealedPolicy.decodeWithPublication(current.plaintext)?.publication else {
            return XCTFail("Expected the withdrawal to be recorded")
        }
        XCTAssertEqual(fixture.publish(pending, using: handoff), .refused)
        XCTAssertTrue(fixture.vault.contains(current, named: "config"))
        XCTAssertNil(PromotionAuthority.PreparedPublication(in: fixture.vault, with: fixture.baseSeal,
                                                           record: record, intent: intent))
        let newIntent = try fixture.beginIntent()
        let fresh = fixture.record(namespace: namespace)
        let restarted = try fixture.prepare(record: fresh, intent: newIntent)
        XCTAssertEqual(fresh.id.generation, record.id.generation)
        XCTAssertEqual(fixture.lock.prepare(restarted.permit), .entered(true))
        XCTAssertEqual(fixture.publish(restarted, using: handoff), .published)
        XCTAssertEqual(SealedPolicy.decodeWithPublication(try fixture.snapshot().plaintext)?.publication, .published(fresh))
    }

    func testIntentChangeDefeatsUnchangedPredecessor() throws {
        let fixture = try Fixture()
        defer { fixture.cleanUp() }
        let predecessor = try fixture.snapshot()
        let intent = try fixture.beginIntent()
        let pending = try fixture.prepare(record: fixture.record(), intent: intent)
        XCTAssertEqual(fixture.lock.prepare(pending.permit), .entered(true))
        XCTAssertNotEqual(try fixture.beginIntent(), intent)

        XCTAssertEqual(fixture.publish(pending, using: try fixture.handoff()), .refused)
        XCTAssertTrue(fixture.vault.contains(predecessor, named: "config"))
    }

    func testOrdinaryCommitVoidsPreparedIntent() throws {
        let fixture = try Fixture()
        defer { fixture.cleanUp() }
        let predecessor = try fixture.snapshot()
        let intent = try fixture.beginIntent()
        let pending = try fixture.prepare(record: fixture.record(), intent: intent)
        let handoff = try fixture.handoff()
        XCTAssertEqual(fixture.lock.prepare(pending.permit), .entered(true))
        var commits = 0
        guard case .entered(let fresh?) = Lifecycle.ordinaryCommit(using: fixture.lock, committing: { commits += 1 })
        else { return XCTFail("Ordinary commit did not enter the publication lock") }
        XCTAssertNotEqual(fresh, intent)
        XCTAssertEqual(commits, 1)
        XCTAssertEqual(fixture.publish(pending, using: handoff), .refused)
        XCTAssertTrue(fixture.vault.contains(predecessor, named: "config"))
    }

    @MainActor
    func testAdoptionRequiresTheCurrentReceiptInstallSealAndSlot() async throws {
        let fixture = try Fixture()
        let suite = UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer {
            defaults.removePersistentDomain(forName: suite)
            fixture.cleanUp()
        }
        let store = Store(dir: fixture.directory, vault: fixture.vault, defaults: defaults)
        let account = "fixture"
        let accountSaved = await withCheckedContinuation { done in
            store.account("mullvad", account) { done.resume(returning: $0) }
        }
        XCTAssertTrue(accountSaved)
        let relay = Server(name: "relay", host: "relay.example.com", ip: "192.0.2.1",
                           publicKey: Data(repeating: 1, count: 32).base64EncodedString(), load: 0)
        let routes: Set<String> = ["primary"]
        store.update {
            $0.routes = [Route(id: "primary", loc: Location(provider: "mullvad", pinned: relay))]
            $0.defaultRoute = "primary"
            $0.opts = ["mullvad": ["disguise": "on"]]
        }
        let saved = await withCheckedContinuation { done in store.confirmSetup { done.resume(returning: $0) } }
        XCTAssertTrue(saved)
        let issued = await store.committedSetup()
        let receipt = try XCTUnwrap(issued)
        struct SavedReceipt: Decodable { let identity: CommitReceipt.Identity }
        let receiptBytes = try XCTUnwrap(fixture.vault.open("commit-receipt.bin"))
        let identity = try JSONDecoder().decode(SavedReceipt.self, from: receiptBytes).identity

        var peer = Nord.peer(relay, Data(repeating: 2, count: 32).base64EncodedString())
        peer.ss = SsHop(server: "11.0.0.1", port: 8388, method: "aes-256-gcm", password: "fixture")
        let links: [String: Link] = ["primary": .wg(relay, peer)]
        let input = Compiler.Input(setup: store.setup, links: links, apps: [:], selfPattern: "^self$")
        let manifest = try PromotionAuthority.Manifest(compiling: input)
        let config = try ConfigVet.check(Compiler.compile(input))
        let publication = SealedPolicy.PublicationRecord.ID(namespace: UUID(), generation: 1, nonce: UUID())
        let slots = PublishedSlot(vault: fixture.vault)
        let selected = try XCTUnwrap(slots.write(.init(nonce: publication.nonce, groupDigest: manifest.digest,
                                                      running: .init(setup: store.setup, links: links,
                                                                     accounts: Running.fingerprints(["mullvad": account])))))
        let revision = Staging.revision(config)
        let record = SealedPolicy.PublicationRecord(
            id: publication, predecessor: nil, owner: fixture.owner, storeID: identity.storeID, setupRevision: identity.revision,
            accountIncarnation: identity.accountIncarnation, setupStamp: store.setupStamp, profile: store.setup.profileSalt,
            appRecordDigest: selected.digest, configRevision: revision, search: nil, manifestDigest: manifest.digest)
        let base = try XCTUnwrap(SealedPolicy.encode(config, owner: fixture.owner, setup: store.setupStamp))
        let seal = try XCTUnwrap(SealedPolicy.encodePublished(base, record: record))
        let session = UUID()
        func installed(_ starts: UInt64) throws -> InstalledSetup {
            try XCTUnwrap(InstalledSetup(reply: InstalledSetupWire.reply(
                stamp: .init(processSession: session, starts: starts), revision: revision)))
        }
        let running = PromotionAuthority.EngineIdentity(publication: publication, installed: try installed(1), path: UUID())
        let engine = PromotionAuthority.TestEngine()
        engine.current = running
        let intent = try fixture.beginIntent()
        let authority = PromotionAuthority(store: store, directory: fixture.directory, lockIdentity: fixture.identity,
                                           owner: fixture.owner, expected: manifest, testEngine: engine)
        let withoutReceipt = await authority.adopt(routes: routes, slots: slots, sealVault: fixture.vault)
        XCTAssertNil(withoutReceipt)
        let granted = await authority.commit(receipt)
        XCTAssertTrue(granted)

        XCTAssertTrue(fixture.vault.write("config", base))
        let ordinarySeal = try fixture.snapshot()
        let prepared = await authority.prepareOrdinaryPublication(in: fixture.vault, installedSeal: ordinarySeal,
                                                                 installed: running.installed, record: record, intent: intent)
        let ordinary = try XCTUnwrap(prepared)
        let restartedInstall = try installed(2)
        let otherInstall = await authority.prepareOrdinaryPublication(in: fixture.vault, installedSeal: ordinarySeal,
                                                                     installed: restartedInstall, record: record, intent: intent)
        let other = try XCTUnwrap(otherInstall)
        XCTAssertNotEqual(other.permit, ordinary.permit)
        XCTAssertEqual(fixture.lock.prepare(ordinary.permit), .entered(true))
        let handoff = try fixture.handoff()
        func publish(current: InstalledSetup?) -> PromotionAuthority.PublishOutcome {
            PromotionAuthority.compareAndPublish(ordinary, lockDirectory: fixture.directory, lockIdentity: fixture.identity,
                                                owner: fixture.owner, using: handoff, currentOrdinaryInstall: { current })
        }
        XCTAssertEqual(publish(current: nil), .refused)
        XCTAssertEqual(publish(current: restartedInstall), .refused)
        XCTAssertTrue(fixture.vault.contains(ordinarySeal, named: "config"))
        XCTAssertEqual(publish(current: running.installed), .published)
        XCTAssertEqual(try fixture.snapshot().plaintext, seal)
        engine.observed = try .init(intent: intent, identity: running, seal: seal, manifest: manifest,
                                    runtime: ConfigVet.owned(ConfigVet.fakeBlock(config, 3), by: fixture.owner), fakeBlock: 3)
        let adopted = await authority.adopt(routes: routes, slots: slots, sealVault: fixture.vault)
        XCTAssertTrue(adopted?.links == links, "The verified publication should supply the selected links")
        let emptyVaultKey = SymmetricKey(size: .bits256)
        let emptySlots = PublishedSlot(vault: Sealed(dir: fixture.directory.appending(path: "empty-slots"),
                                                     key: { emptyVaultKey }))
        let missingSlot = await authority.adopt(routes: routes, slots: emptySlots, sealVault: fixture.vault)
        XCTAssertNil(missingSlot)

        engine.current = .init(publication: publication, installed: restartedInstall, path: running.path)
        let restarted = await authority.adopt(routes: routes, slots: slots, sealVault: fixture.vault)
        XCTAssertNil(restarted)
        engine.current = running
        XCTAssertTrue(fixture.vault.write("config", base))
        let replaced = await authority.adopt(routes: routes, slots: slots, sealVault: fixture.vault)
        XCTAssertNil(replaced)
        XCTAssertTrue(fixture.vault.write("config", seal))
        store.extensionWipePending = true
        let forgotten = await authority.adopt(routes: routes, slots: slots, sealVault: fixture.vault)
        XCTAssertNil(forgotten)
    }

    func testUnsyncedRenameHasUncertainOutcome() throws {
        let fixture = try Fixture(sync: { false })
        defer { fixture.cleanUp() }
        let record = fixture.record()
        let pending = try fixture.prepare(record: record, intent: fixture.beginIntent())
        XCTAssertEqual(fixture.lock.prepare(pending.permit), .entered(true))
        let handoff = try fixture.handoff()

        XCTAssertEqual(fixture.publish(pending, using: handoff), .uncertain)
        let selected = try fixture.snapshot()
        XCTAssertEqual(SealedPolicy.decodeWithPublication(selected.plaintext)?.publication, .published(record))
        XCTAssertEqual(fixture.publish(pending, using: handoff), .refused)
        XCTAssertTrue(fixture.vault.contains(selected, named: "config"))
    }

    private struct Fixture: Sendable {
        let directory: URL
        let identity: SharedLockIdentity
        let owner = geteuid()
        let lock: PublicationLock
        let vault: Sealed
        let baseSeal: Data

        init(sync: (@Sendable () -> Bool)? = nil) throws {
            directory = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
            let key = SymmetricKey(size: .bits256)
            vault = Sealed(dir: directory, sync: sync, key: { key })
            do {
                let path = directory.appending(path: PublicationLock.name).path
                let fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0o600)
                guard fd >= 0 else { throw Fail("Test lock could not be created") }
                defer { close(fd) }
                var info = stat()
                guard fstat(fd, &info) == 0 else { throw Fail("Test lock could not be identified") }
                identity = .init(device: info.st_dev, inode: info.st_ino)
                lock = PublicationLock(directory: directory, identity: identity, ownerUID: owner)
                baseSeal = try XCTUnwrap(SealedPolicy.encode("{}", owner: owner, setup: "test-stamp"))
                guard vault.write("config", baseSeal) else { throw Fail("Test seal could not be written") }
            } catch {
                try? FileManager.default.removeItem(at: directory)
                throw error
            }
        }

        func cleanUp() { try? FileManager.default.removeItem(at: directory) }

        func snapshot() throws -> Sealed.Snapshot { try XCTUnwrap(vault.openSnapshot("config")) }

        func handoff() throws -> FileHandle { try XCTUnwrap(lock.openHandoff()) }

        func beginIntent() throws -> UUID {
            guard case .entered(let intent) = lock.invalidate(before: { $0 }) else {
                throw Fail("Test intent was refused")
            }
            return intent
        }

        func record(namespace: UUID = UUID(), after predecessor: SealedPolicy.PublicationRecord.ID? = nil)
            -> SealedPolicy.PublicationRecord {
            .init(id: .init(namespace: predecessor?.namespace ?? namespace,
                            generation: (predecessor?.generation ?? 0) + 1, nonce: UUID()), predecessor: predecessor,
                  owner: owner, storeID: UUID(), setupRevision: 1, accountIncarnation: UUID(), setupStamp: "test-stamp",
                  profile: nil, appRecordDigest: Data(repeating: 1, count: 32),
                  configRevision: Staging.revision("{}", search: nil), search: nil,
                  manifestDigest: Data(repeating: 2, count: 32))
        }

        func prepare(record: SealedPolicy.PublicationRecord, intent: UUID) throws
            -> PromotionAuthority.PreparedPublication {
            try XCTUnwrap(.init(in: vault, with: baseSeal, record: record, intent: intent))
        }

        func publish(_ prepared: PromotionAuthority.PreparedPublication, using handoff: FileHandle)
            -> PromotionAuthority.PublishOutcome {
            PromotionAuthority.compareAndPublish(prepared, lockDirectory: directory, lockIdentity: identity,
                                                 owner: owner, using: handoff)
        }
    }
}
