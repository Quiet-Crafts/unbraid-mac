import CryptoKit
import Darwin
import Foundation
import XCTest

@MainActor
final class RestartSimulatorTests: XCTestCase {
    private typealias Boundary = PublicationTestBoundary
    private static let routes: Set<String> = ["primary", "alias"]
    private static let account = "fixture-account"
    private static let fakeBlock = 3
    private static let afterRename: [Boundary.Point] = [.afterRename, .beforeDirectorySync, .afterDirectorySync,
                                                         .beforeConfirmSync, .afterConfirmSync, .beforeReply, .afterReply]

    private struct Request: Codable {
        let intent: UUID
        let bytes: Data
        let device: dev_t
        let inode: ino_t
    }

    func testPublicationRestartsAtEveryBoundary() throws {
        let sealed: [Boundary.Point] = [.beforeWrite, .afterWrite, .beforeFileSync, .afterFileSync,
                                        .beforeRename, .afterRename]
        let durability: [Boundary.Point] = [.beforeDirectorySync, .afterDirectorySync]
        let lock: [Boundary.Point] = [.beforeWrite, .afterWrite, .beforeTruncate, .afterTruncate,
                                      .beforeFileSync, .afterFileSync]
        let reply: [Boundary.Point] = [.beforeReply, .afterReply]
        let app: [(String, [Boundary.Point])] = [
            ("invalidate", lock), ("setup", sealed + durability),
            ("receipt", sealed + durability + [.beforeConfirmSync, .afterConfirmSync]),
            ("slot", sealed + durability + [.beforeSlotRename, .afterSlotRename, .beforeConfirmSync, .afterConfirmSync]),
            ("prepare", lock + reply)
        ]
        let tunnel: [(String, [Boundary.Point])] = [
            ("config", sealed + durability + [.beforeConfirmSync, .afterConfirmSync] + reply)
        ]
        for (stage, points) in app + tunnel {
            for point in points {
                let published = stage == "config" && Self.afterRename.contains(point)
                let replacedReceipt = (stage == "receipt" && Self.afterRename.contains(point)) ||
                    ["slot", "prepare", "config"].contains(stage)
                try restart(cut: "\(stage):\(point.rawValue)", generation: published ? 2 : 1,
                            replacedReceipt: replacedReceipt)
            }
        }
        try restart(cut: "none", generation: 2, replacedReceipt: true)
    }

    private func restart(cut: String, generation: UInt64, replacedReceipt: Bool) throws {
        let dir = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        let fixture = try Fixture(dir: dir)
        defer { fixture.cleanUp() }
        try runWorker(dir: dir, cut: cut, expectsDeath: cut != "none" && !cut.hasPrefix("config:"))

        let oldBytes = try XCTUnwrap(try fixture.tunnel.open("restart-baseline"), cut)
        let currentBytes = try XCTUnwrap(try fixture.tunnel.open("config"), cut)
        let old = try XCTUnwrap(Fixture.publication(oldBytes), cut)
        let current = try XCTUnwrap(Fixture.publication(currentBytes), cut)
        XCTAssertEqual(old.id.generation, 1, cut)
        XCTAssertEqual(current.id.generation, generation, cut)
        XCTAssertEqual(current.id.namespace, old.id.namespace, cut)
        let receipt = try fixture.savedReceipt()
        XCTAssertEqual(receipt.storeID, old.storeID, cut)
        XCTAssertEqual(receipt.revision, old.setupRevision + (replacedReceipt ? 1 : 0), cut)
        if generation == 1 {
            XCTAssertTrue(currentBytes == oldBytes, cut)
        } else {
            XCTAssertEqual(current.predecessor, old.id, cut)
            XCTAssertNotEqual(current.appRecordDigest, old.appRecordDigest, cut)
        }
        let setup = fixture.store().setup
        try fixture.assertSelected(old, named: "restart-baseline", bytes: oldBytes, setup: setup, port: 8388, cut: cut)
        try fixture.assertSelected(current, named: "config", bytes: currentBytes, setup: setup,
                                   port: generation == 1 ? 8388 : 8389, cut: cut)
        XCTAssertFalse(SealedPolicy.accepts(currentBytes, appStarted: false), cut)
        let replied = cut == "none" || cut == "config:\(Boundary.Point.afterReply.rawValue)"
        XCTAssertEqual(try fixture.tunnel.open("restart-reply") != nil, replied, cut)
        let lockFile = fixture.app.dir.appending(path: PublicationLock.name)
        let lockID = try lockIdentity(lockFile)
        let gate = SharedGate.run(file: lockFile, identity: lockID, ownerUID: geteuid(), mode: 0o600, writable: false) { _ in true }
        XCTAssertEqual(gate, .entered(true), cut)
    }

    private func runWorker(dir: URL, cut: String, expectsDeath: Bool, handoff: FileHandle? = nil) throws {
        let child = Process()
        child.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
        child.arguments = ["xctest", "-XCTest", "RestartSimulatorTests/testPublicationWorker",
                           Bundle(for: Self.self).bundleURL.path]
        child.environment = ["UNBRAID_RESTART_DIR": dir.path, "UNBRAID_RESTART_CUT": cut,
                             "UNBRAID_RESTART_EXT": handoff == nil ? "0" : "1"]
        child.standardInput = handoff ?? FileHandle.nullDevice
        child.standardOutput = FileHandle.nullDevice
        child.standardError = FileHandle.nullDevice
        let exited = DispatchSemaphore(value: 0)
        child.terminationHandler = { _ in exited.signal() }
        try child.run()
        guard exited.wait(timeout: .now() + (handoff == nil ? 45 : 30)) == .success else {
            kill(child.processIdentifier, SIGKILL)
            throw Fail("Publication worker timed out at \(cut)")
        }
        let status = child.terminationStatus
        try require(expectsDeath ? child.terminationReason == .uncaughtSignal && status == SIGKILL
                                  : child.terminationReason == .exit && status == 0,
                    "Worker exited with status \(status) at \(cut)")
    }

    func testPublicationWorker() async throws {
        let env = ProcessInfo.processInfo.environment
        // The restart matrix runs this as a child process with its directory and cut. In a normal run it has nothing to do
        // and passes: a skip would fail the release check, which requires every test to pass and none to be skipped.
        guard let path = env["UNBRAID_RESTART_DIR"], let cut = env["UNBRAID_RESTART_CUT"] else { return }
        let f = try Fixture(dir: URL(fileURLWithPath: path, isDirectory: true))
        defer { Boundary.observer.withLock { $0 = nil } }
        if env["UNBRAID_RESTART_EXT"] == "1" {
            try publish(f, cut: cut)
            return
        }
        let store = f.store()
        let saved = await withCheckedContinuation { done in
            store.account("mullvad", Self.account) { done.resume(returning: $0) }
        }
        try require(saved, "save account")
        store.update {
            $0.routes = [Route(id: "primary", loc: Location(provider: "mullvad", pinned: Fixture.relay)),
                         Route(id: "alias", loc: Location(provider: "mullvad"))]
            $0.defaultRoute = "primary"
            $0.apps = ["test.alias": "alias"]
            $0.opts = ["mullvad": ["disguise": "on"]]
        }
        try await confirm(store)
        let file = f.app.dir.appending(path: PublicationLock.name)
        try require(FileManager.default.createFile(atPath: file.path, contents: nil,
                                                   attributes: [.posixPermissions: 0o600]), "create lock")
        let lockID = try lockIdentity(file)
        let lock = PublicationLock(directory: f.app.dir, identity: lockID)
        let recorder = InstallStampRecorder()
        let engine = PromotionAuthority.TestEngine()
        let oldID = SealedPolicy.PublicationRecord.ID(namespace: UUID(), generation: 1, nonce: UUID())
        let issued = await store.committedSetup()
        let original = try f.prepare(store, receipt: XCTUnwrap(issued), port: 8388, id: oldID, predecessor: nil)
        try require(f.tunnel.write("config", original.bytes), "write baseline")
        try require(f.tunnel.write("restart-baseline", original.bytes), "keep baseline oracle")
        guard case .entered(let oldIntent) = lock.invalidate(before: { $0 }) else { throw Fail("Baseline intent") }
        try await observe(original, store: store, fixture: f, lockID: lockID, recorder: recorder,
                          engine: engine, intent: oldIntent)
        let oldInstall = try XCTUnwrap(recorder.current)
        arm("invalidate", cut: cut)
        guard case .entered(let intent) = lock.invalidate(before: { $0 }) else { throw Fail("Invalidate intent") }
        arm("setup", cut: cut)
        try await confirm(store)
        try require(f.savedReceipt().revision == original.record.setupRevision, "setup must leave the baseline receipt in place")
        arm("receipt", cut: cut)
        let receipt = await store.committedSetup()
        let nextID = SealedPolicy.PublicationRecord.ID(namespace: oldID.namespace, generation: 2, nonce: UUID())
        arm("slot", cut: cut)
        let next = try f.prepare(store, receipt: XCTUnwrap(receipt), port: 8389, id: nextID, predecessor: oldID)
        try require(original.proof.permitsShadowsocksRetry(to: next.proof, routes: Self.routes), "same retry group")
        let permit = PublicationLock.Permit(intent: intent, operationDigest: Data(SHA256.hash(data: next.bytes)))
        arm("prepare", cut: cut)
        try require(lock.prepare(permit) == .entered(true), "prepare permit")
        Boundary.hit(.beforeReply)
        let descriptor = try XCTUnwrap(lock.openHandoff())
        Boundary.hit(.afterReply)
        Boundary.observer.withLock { $0 = nil }
        let request = Request(intent: intent, bytes: next.bytes, device: lockID.device, inode: lockID.inode)
        try require(f.app.write("restart-request", try JSONEncoder().encode(request)), "write fixture request")
        let interrupted = cut.hasPrefix("config:")
        try runWorker(dir: f.dir, cut: cut, expectsDeath: interrupted, handoff: descriptor)
        if interrupted { return }
        let reply = try JSONDecoder().decode([String: String].self, from: XCTUnwrap(try f.tunnel.open("restart-reply")))
        let installed = try XCTUnwrap(InstalledSetup(reply: reply))
        try await observe(next, store: store, fixture: f, lockID: lockID, recorder: recorder,
                          engine: engine, intent: intent, installed: installed)
        XCTAssertNotEqual(installed.stamp.processSession, oldInstall.processSession)
        let reopened = f.store()
        let stale = await reopened.consumeCommitReceipt(next.receipt)
        XCTAssertNil(stale)
        XCTAssertEqual(cut, "none", "Worker never reached the requested cut")
    }

    private func arm(_ stage: String, cut: String) {
        Boundary.observer.withLock { handler in
            handler = { point in
                guard cut == "\(stage):\(point.rawValue)" else { return }
                // A background writer can return from kill before the process dies. Keep it at the cut.
                guard kill(getpid(), SIGKILL) == 0 else { _exit(EXIT_FAILURE) }
                while true { pause() }
            }
        }
    }

    private func publish(_ f: Fixture, cut: String) throws {
        let request = try JSONDecoder().decode(Request.self, from: XCTUnwrap(try f.app.open("restart-request")))
        let record = try XCTUnwrap(Fixture.publication(request.bytes))
        let old = try XCTUnwrap(try f.tunnel.openSnapshot("config"))
        try require(Fixture.publication(old.plaintext)?.id == record.predecessor, "match publication predecessor")
        let slot = PublishedSlot.Selection(nonce: record.id.nonce, digest: record.appRecordDigest,
                                           groupDigest: record.manifestDigest)
        let lockID = SharedLockIdentity(device: request.device, inode: request.inode)
        let lock = PublicationLock(directory: f.app.dir, identity: lockID)
        let permit = PublicationLock.Permit(intent: request.intent, operationDigest: Data(SHA256.hash(data: request.bytes)))
        let checked = try XCTUnwrap(SealedPolicy.decodeWithPublication(request.bytes)).config
        let runtime = try ConfigVet.owned(ConfigVet.fakeBlock(checked, Self.fakeBlock), by: geteuid())
        let recorder = InstallStampRecorder()
        try recorder.startOrReload(runtime, on: Service())
        let stamp = try XCTUnwrap(recorder.current)
        arm("config", cut: cut)
        try require(f.tunnel.replace("config", with: request.bytes, committing: { rename in
            lock.publish(permit, using: .standardInput, checking: {
                f.tunnel.contains(old, named: "config") && f.slots.read(slot, current: { slot }) != nil
            }, rename: rename) == .entered(true)
        }), "publish exact predecessor")
        let readBack = try XCTUnwrap(try f.tunnel.openSnapshot("config"))
        try require(readBack.plaintext == request.bytes && f.tunnel.syncDirectory() &&
                    f.tunnel.contains(readBack, named: "config"), "confirm exact durable seal")
        Boundary.hit(.beforeReply)
        let reply = InstalledSetupWire.reply(stamp: stamp, revision: record.configRevision)
        try require(f.tunnel.write("restart-reply", try JSONEncoder().encode(reply)), "write fixture reply")
        Boundary.hit(.afterReply)
    }

    private func confirm(_ store: Store) async throws {
        let saved = await withCheckedContinuation { done in store.confirmSetup { done.resume(returning: $0) } }
        try require(saved, "confirm setup")
    }

    private func lockIdentity(_ file: URL) throws -> SharedLockIdentity {
        var info = stat()
        try require(lstat(file.path, &info) == 0, "pin lock")
        return SharedLockIdentity(device: info.st_dev, inode: info.st_ino)
    }

    private func observe(_ candidate: Fixture.Candidate, store: Store, fixture: Fixture, lockID: SharedLockIdentity,
                         recorder: InstallStampRecorder, engine: PromotionAuthority.TestEngine, intent: UUID,
                         installed observedInstall: InstalledSetup? = nil) async throws {
        let installed: InstalledSetup
        if let observedInstall { installed = observedInstall }
        else {
            try recorder.startOrReload(candidate.runtime, on: Service())
            let stamp = try XCTUnwrap(recorder.current)
            installed = try XCTUnwrap(InstalledSetup(reply: InstalledSetupWire.reply(stamp: stamp,
                                                                                    revision: candidate.record.configRevision)))
        }
        let identity = PromotionAuthority.EngineIdentity(publication: candidate.record.id, installed: installed, path: UUID())
        engine.current = identity
        engine.observed = try .init(intent: intent, identity: identity,
                                    seal: XCTUnwrap(try fixture.tunnel.open("config")), manifest: candidate.manifest,
                                    runtime: candidate.runtime, fakeBlock: Self.fakeBlock)
        let authority = PromotionAuthority(store: store, directory: fixture.app.dir, lockIdentity: lockID,
                                           owner: geteuid(), expected: candidate.manifest, testEngine: engine)
        try require(await authority.commit(candidate.receipt), "consume receipt")
        let confirmed = await authority.read(routes: Self.routes)
        try require(confirmed?.routes == Self.routes, "read verified installed group")
        let replay = await authority.commit(candidate.receipt)
        XCTAssertFalse(replay)
    }

    private struct Service: InstallStampService {
        func startOrReload(_ config: String) throws {}
        func stop() throws {}
    }

    private func require(_ condition: Bool, _ operation: String) throws {
        guard condition else { throw Fail(operation) }
    }

    @MainActor
    private struct Fixture {
        struct Candidate {
            let receipt: CommitReceipt
            let record: SealedPolicy.PublicationRecord
            let bytes: Data
            let manifest: PromotionAuthority.Manifest
            let proof: InstalledManifest
            let runtime: String
        }
        private struct Receipt: Decodable { let identity: CommitReceipt.Identity }
        static let relay = Server(name: "relay", host: "relay.example.com", ip: "192.0.2.1",
                                  publicKey: Data(repeating: 1, count: 32).base64EncodedString(), load: 0)
        let dir: URL
        let app: Sealed
        let tunnel: Sealed
        let defaults: UserDefaults
        var slots: PublishedSlot { PublishedSlot(vault: app) }

        init(dir: URL) throws {
            self.dir = dir
            // Derive a disposable fixture key so the restarted reader needs only the directory name.
            let key = SymmetricKey(data: SHA256.hash(data: Data(dir.lastPathComponent.utf8)))
            app = Sealed(dir: dir.appending(path: "app"), key: { key })
            tunnel = Sealed(dir: dir.appending(path: "tunnel"), key: { key })
            defaults = try XCTUnwrap(UserDefaults(suiteName: dir.lastPathComponent))
        }

        func store() -> Store { Store(dir: app.dir, vault: app, defaults: defaults) }

        func savedReceipt() throws -> CommitReceipt.Identity {
            try JSONDecoder().decode(Receipt.self, from: XCTUnwrap(try app.open("commit-receipt.bin"))).identity
        }

        func cleanUp() {
            defaults.removePersistentDomain(forName: dir.lastPathComponent)
            try? FileManager.default.removeItem(at: dir)
        }

        static func publication(_ bytes: Data) -> SealedPolicy.PublicationRecord? {
            guard case .published(let record) = SealedPolicy.decodeWithPublication(bytes)?.publication else { return nil }
            return record
        }

        func input(_ setup: Setup, port: Int) -> Compiler.Input {
            var peer = Nord.peer(Self.relay, Data(repeating: 2, count: 32).base64EncodedString())
            peer.ss = SsHop(server: "11.0.0.1", port: port, method: "aes-256-gcm", password: "fixture-password")
            let links = Dictionary(uniqueKeysWithValues: routes.map { ($0, Link.wg(Self.relay, peer)) })
            return Compiler.Input(setup: setup, links: links, apps: ["test.alias": ["^alias$"]], selfPattern: "^self$")
        }

        func prepare(_ store: Store, receipt: CommitReceipt, port: Int, id: SealedPolicy.PublicationRecord.ID,
                     predecessor: SealedPolicy.PublicationRecord.ID?) throws -> Candidate {
            let identity = try savedReceipt()
            let input = input(store.setup, port: port)
            let manifest = try PromotionAuthority.Manifest(compiling: input)
            let compiled = try Compiler.compileWithInstalledManifest(input)
            let checked = try ConfigVet.check(compiled.config)
            let running = Running.State(setup: store.setup, links: input.links,
                                        accounts: Running.fingerprints(["mullvad": account]))
            let slot = try XCTUnwrap(slots.write(.init(nonce: id.nonce, groupDigest: manifest.digest, running: running)))
            let owner = geteuid()
            let record = SealedPolicy.PublicationRecord(id: id, predecessor: predecessor, owner: owner,
                storeID: identity.storeID, setupRevision: identity.revision, accountIncarnation: identity.accountIncarnation,
                setupStamp: store.setupStamp, profile: store.setup.profileSalt, appRecordDigest: slot.digest,
                configRevision: Staging.revision(checked), search: nil, manifestDigest: manifest.digest)
            let bare = try XCTUnwrap(SealedPolicy.encode(checked, owner: owner, setup: store.setupStamp))
            let bytes = try XCTUnwrap(SealedPolicy.encodePublished(bare, record: record))
            let runtime = try ConfigVet.owned(ConfigVet.fakeBlock(checked, fakeBlock), by: owner)
            return Candidate(receipt: receipt, record: record, bytes: bytes, manifest: manifest,
                             proof: compiled.manifest, runtime: runtime)
        }

        func assertSelected(_ record: SealedPolicy.PublicationRecord, named name: String, bytes: Data,
                            setup: Setup, port: Int, cut: String) throws {
            func selection(_ record: SealedPolicy.PublicationRecord) -> PublishedSlot.Selection {
                .init(nonce: record.id.nonce, digest: record.appRecordDigest, groupDigest: record.manifestDigest)
            }
            let slot = try XCTUnwrap(slots.read(selection(record), current: {
                guard let bytes = try? tunnel.open(name), let current = Self.publication(bytes) else { return nil }
                return selection(current)
            }), cut)
            let expected = input(setup, port: port)
            let compiled = try Compiler.compileWithInstalledManifest(expected)
            let checked = try ConfigVet.check(compiled.config)
            XCTAssertTrue(SealedPolicy.decodeWithPublication(bytes)?.config == checked, cut)
            XCTAssertTrue(slot.running.links == expected.links, cut)
            XCTAssertTrue(slot.running.setup == Running.recorded(setup), cut)
            XCTAssertTrue(slot.running.accounts == Running.fingerprints(["mullvad": account]), cut)
        }
    }
}
