import CryptoKit
import Darwin
import Foundation

/// Verifies the selected, installed baseline of an attended retry session.
@MainActor
final class PromotionAuthority {
    nonisolated struct ConfirmedGroup: Equatable, Sendable {
        fileprivate let publication: SealedPolicy.PublicationRecord
        fileprivate let intent: UUID
        fileprivate let installed: InstalledSetup
        fileprivate let path: UUID
        let tag: String
        let routes: Set<String>
        let probe: ProbeTarget?
    }

    nonisolated struct ProbeTarget: Equatable, Sendable {
        let port: Int
        let password: String
        let dns: String?
    }

    /// The published digest commits to the checked bytes and the compiler-only facts. The
    /// checked bytes also determine the manifest's wire digests and retry invariant.
    nonisolated struct Manifest {
        let digest: Data
        fileprivate let proof: InstalledManifest
        fileprivate let probes: [String: ProbeTarget]

        private struct Member: Encodable {
            let tag: String
            let route: String
            let relay: [String]
            let peer: WgPeer
            let junk: Int
        }

        private struct Contents: Encodable {
            let version = 1
            let checked: String
            let blocked: [String]
            let members: [Member]
        }

        // The commitment is only used in the attended process that compiled the manifest.
        private static let key = SymmetricKey(size: .bits256)

        init(compiling input: Compiler.Input) throws {
            let compiled = try Compiler.compileWithInstalledManifest(input)
            let gated = Compiler.gated(input)
            let checked = try ConfigVet.check(compiled.config, tailnetDNSEnabled: gated.tailnetDNSEnabled,
                                              hasTailnetDNSCopy: gated.tsDns != nil)
            proof = compiled.manifest
            guard proof.checkedDigest == .init(checked) else { throw Fail("Manifest configuration changed") }
            let members = try proof.groups.sorted { $0.key < $1.key }.flatMap { tag, group in
                try group.keys.sorted().map { route in
                    guard case .wg(let relay, var peer, _, _)? = gated.links[route] else {
                        throw Fail("Missing manifest member")
                    }
                    peer.ss = nil
                    return Member(tag: tag, route: route, relay: [relay.name, relay.host, relay.ip, relay.publicKey],
                                  peer: peer, junk: peer.junk)
                }
            }
            let encoder = JSONEncoder()
            encoder.outputFormatting = .sortedKeys
            let bytes = try encoder.encode(Contents(checked: checked, blocked: proof.blocked.sorted(), members: members))
            digest = Data(HMAC<SHA256>.authenticationCode(for: bytes, using: Self.key))
            if let probe = gated.probe {
                probes = try Compiler.probeDNS(input).mapValues {
                    ProbeTarget(port: probe.port, password: probe.password, dns: $0)
                }
            } else {
                probes = [:]
            }
        }
    }

    nonisolated struct EngineIdentity: Equatable {
        let publication: SealedPolicy.PublicationRecord.ID
        let installed: InstalledSetup
        let path: UUID
    }

    nonisolated struct Observation {
        let intent: UUID
        let identity: EngineIdentity
        let seal: Data
        let manifest: Manifest
        let runtime: String
        let fakeBlock: Int
    }

    nonisolated struct PreparedPublication: Sendable {
        fileprivate static let name = "config"
        let permit: PublicationLock.Permit
        fileprivate let vault: Sealed
        fileprivate let predecessor: Sealed.Snapshot
        fileprivate let replacement: Data
        fileprivate let owner: uid_t
        fileprivate let ordinaryInstall: InstalledSetup?

        /// Read the predecessor from the seal vault. The caller supplies the separately checked new seal and record.
        init?(in vault: Sealed, with seal: Data, record: SealedPolicy.PublicationRecord, intent: UUID) {
            self.init(in: vault, with: seal, record: record, intent: intent, ordinary: nil)
        }

        fileprivate init?(in vault: Sealed, with seal: Data, record: SealedPolicy.PublicationRecord, intent: UUID,
                          ordinary: (install: InstalledSetup, seal: Sealed.Snapshot)?) {
            guard let predecessor = try? vault.openSnapshot(Self.name),
                  let current = SealedPolicy.decodeWithPublication(predecessor.plaintext),
                  current.owner == record.owner, !current.fallback else { return nil }
            if let ordinary {
                guard predecessor.ciphertext == ordinary.seal.ciphertext,
                      Lifecycle.ordinaryPublicationMatches(ordinary.install, durableSeal: predecessor.plaintext,
                                                          currentOwner: record.owner) else { return nil }
            }
            switch current.publication {
            case .legacy:
                guard record.predecessor == nil else { return nil }
            case .published(let previous):
                guard record.predecessor == previous.id else { return nil }
            case .withdrawn(let namespace):
                guard record.predecessor == nil, record.id.namespace == namespace else { return nil }
            }
            guard let replacement = SealedPolicy.encodePublished(seal, record: record) else { return nil }
            // The permit binds the exact file read and envelope to be written. An ordinary
            // publication also binds the witnessed run, even when two installs have identical config.
            var operation = Data(SHA256.hash(data: predecessor.ciphertext))
            operation.append(contentsOf: SHA256.hash(data: replacement))
            if let stamp = ordinary?.install.stamp {
                operation.append(contentsOf: stamp.processSession.uuidString.utf8)
                withUnsafeBytes(of: stamp.starts.bigEndian) { operation.append(contentsOf: $0) }
            }
            permit = .init(intent: intent, operationDigest: Data(SHA256.hash(data: operation)))
            self.vault = vault
            self.predecessor = predecessor
            self.replacement = replacement
            owner = record.owner
            ordinaryInstall = ordinary?.install
        }
    }

    nonisolated enum PublishOutcome: Equatable, Sendable {
        case published
        case refused
        case busy
        // Reconcile from the vault before acting. A rename may already have selected this record.
        case uncertain
    }

    /// Dormant until the extension can authorize the live run and verify published seals when reading them.
    nonisolated static func compareAndPublish(_ prepared: PreparedPublication, lockDirectory: URL,
                                             lockIdentity: SharedLockIdentity, owner: uid_t, using descriptor: FileHandle,
                                             currentOrdinaryInstall: () -> InstalledSetup? = { nil })
        -> PublishOutcome {
        guard prepared.owner == owner else { return .refused }
        let lock = PublicationLock(directory: lockDirectory, identity: lockIdentity, ownerUID: owner)
        let vault = prepared.vault
        let name = PreparedPublication.name
        var outcome: SharedGateOutcome<Bool> = .unavailable
        // Sealed prepares and syncs the encrypted temporary file before asking for the final rename.
        let replaced = vault.replace(name, with: prepared.replacement, committing: { rename in
            outcome = lock.publish(prepared.permit, using: descriptor, checking: {
                guard vault.contains(prepared.predecessor, named: name) else { return false }
                // The extension supplies an install only while the same owner remains eligible.
                return prepared.ordinaryInstall.map { currentOrdinaryInstall() == $0 } ?? true
            }, rename: rename)
            return outcome == .entered(true)
        })
        switch outcome {
        case .entered(true):
            guard replaced, vault.syncDirectory(),
                  (try? vault.open(name)) == prepared.replacement else { return .uncertain }
            return .published
        case .entered(false), .unavailable: return .refused
        case .busy: return .busy
        case .lost: return .uncertain
        }
    }

    private struct Grant {
        let receipt: CommitReceipt
        let identity: CommitReceipt.Identity
        let stamp: String
    }

    private let store: Store
    private let owner: uid_t
    private let lockFile: URL
    private let lockIdentity: SharedLockIdentity
    private let expected: Manifest
    private var grant: Grant?

    init(store: Store, directory: URL, lockIdentity: SharedLockIdentity, owner: uid_t, expected: Manifest) {
        self.store = store
        self.owner = owner
        self.lockFile = directory.appending(path: PublicationLock.name)
        self.lockIdentity = lockIdentity
        self.expected = expected
    }

    func commit(_ receipt: CommitReceipt) async -> Bool {
        guard store.setup.disguiseMode("mullvad") == .shadowsocks,
              let identity = await store.consumeCommitReceipt(receipt), !Task.isCancelled,
              grant.map({ $0.identity.storeID == identity.storeID && $0.identity.revision < identity.revision }) ?? true
        else { return false }
        grant = Grant(receipt: receipt, identity: identity, stamp: store.setupStamp)
        return true
    }

    func read(routes: Set<String>) async -> ConfirmedGroup? {
        await withVerifiedGroup(routes: routes) { group, _ in group }
    }

    /// Attended ordinary commit may attach a record only to the exact seal its own persistence confirmed.
    /// Use the install's persistence result and the nonce returned by ordinaryCommit.
    /// A separate safe seal or failed write supplies no install seal.
    func prepareOrdinaryPublication(in vault: Sealed, installedSeal: Sealed.Snapshot?, installed: InstalledSetup,
                                    record: SealedPolicy.PublicationRecord, intent: UUID) async -> PreparedPublication? {
        guard let grant, let installedSeal, await store.committedSetup() === grant.receipt, !Task.isCancelled,
              self.grant?.receipt === grant.receipt, matchesCommit(record, grant: grant),
              currentIntent() == intent, let seal = SealedPolicy.decodeWithPublication(installedSeal.plaintext),
              expected.proof.checkedDigest == .init(seal.config), vault.syncDirectory() else { return nil }
        return PreparedPublication(in: vault, with: installedSeal.plaintext, record: record, intent: intent,
                                   ordinary: (installed, installedSeal))
    }

    /// Read only the slot selected by the verified seal. Reopen that seal on both sides of the slot read.
    func adopt(routes: Set<String>, slots: PublishedSlot, sealVault: Sealed) async -> Running.State? {
        await withVerifiedGroup(routes: routes) { group, observed in
            let record = group.publication
            let selected = PublishedSlot.Selection(nonce: record.id.nonce, digest: record.appRecordDigest,
                                                   groupDigest: record.manifestDigest)
            let slot = slots.read(selected) {
                guard (try? sealVault.open(PreparedPublication.name)) == observed.seal,
                      currentEngineIdentity() == observed.identity,
                      !store.extensionWipePending else { return nil }
                return selected
            }
            let accounts = Running.fingerprints(store.accounts)
            // matchesCommit checks the profile against the seal. The slot stores only the operational setup.
            guard let running = slot?.running, Set(running.links.keys) == routes,
                  running.setup == Running.recorded(store.setup),
                  let recordedAccounts = running.accounts,
                  recordedAccounts.allSatisfy({ accounts[$0.key] == $0.value }) else { return nil }
            return running
        }
    }

    private func withVerifiedGroup<T: Sendable>(routes: Set<String>, use: (ConfirmedGroup, Observation) -> T?) async -> T? {
        guard !Task.isCancelled, let grant, let intent = currentIntent(),
              let observed = await readObservation(intent: intent),
              await store.committedSetup() === grant.receipt, !Task.isCancelled,
              self.grant?.receipt === grant.receipt else { return nil }

        let outcome: SharedGateOutcome<T?> = SharedGate.run(
            file: lockFile, identity: lockIdentity, ownerUID: owner, mode: 0o600, writable: false,
            { fd in
                guard Self.intent(in: fd) == intent, observed.intent == intent,
                      let current = currentEngineIdentity(),
                      let group = verifiedGroup(routes: routes, grant: grant, current: current, observed: observed)
                else { return nil }
                return use(group, observed)
            }
        )
        guard case .entered(let group) = outcome else { return nil }
        return group
    }

    private func verifiedGroup(routes: Set<String>, grant: Grant, current: EngineIdentity,
                               observed: Observation) -> ConfirmedGroup? {
        guard let seal = SealedPolicy.decodeWithPublication(observed.seal),
              case .published(let record) = seal.publication, record.id == current.publication,
              observed.identity == current, current.installed.revision == record.configRevision,
              matchesCommit(record, grant: grant), record.manifestDigest == observed.manifest.digest,
              let tag = expected.proof.groupTag(for: routes), expected.proof.wire["ss-\(tag)"] != nil,
              ConfigVet.verifyInstalled(observed.manifest.proof, expected: expected.proof, checked: seal.config,
                                        runtime: observed.runtime, routes: routes, owner: owner, fakeBlock: observed.fakeBlock)
        else { return nil }

        let members = store.setup.routes.filter { routes.contains($0.id) && !$0.imported && $0.loc.provider == "mullvad" }
        guard members.count == routes.count, Set(members.map(\.id)) == routes,
              members.contains(where: { $0.loc.pinned != nil }) else { return nil }
        return .init(publication: record, intent: observed.intent, installed: current.installed, path: current.path,
                     tag: tag, routes: routes, probe: expected.probes[tag])
    }

    private func matchesCommit(_ record: SealedPolicy.PublicationRecord, grant: Grant) -> Bool {
        !store.extensionWipePending && record.owner == owner && record.storeID == grant.identity.storeID
            && record.setupRevision == grant.identity.revision && record.accountIncarnation == grant.identity.accountIncarnation
            && store.setupStamp == grant.stamp && record.setupStamp == grant.stamp && record.profile == store.setup.profileSalt
            && store.setup.disguiseMode("mullvad") == .shadowsocks && record.manifestDigest == expected.digest
    }

    private func currentIntent() -> UUID? {
        guard case .entered(let intent) = SharedGate.run(
            file: lockFile, identity: lockIdentity, ownerUID: owner, mode: 0o600, writable: false, Self.intent(in:)
        ) else { return nil }
        return intent
    }

    /// Read PublicationLock's intent record from the descriptor SharedGate has already pinned.
    private static func intent(in fd: Int32) -> UUID? {
        let nonceEnd = 1 + MemoryLayout<uuid_t>.size
        let bodySize = nonceEnd + SHA256.Digest.byteCount
        let size = bodySize + SHA256.Digest.byteCount
        var bytes = [UInt8](repeating: 0, count: size + 1)
        let count = bytes.withUnsafeMutableBytes { pread(fd, $0.baseAddress, $0.count, 0) }
        guard count == size, bytes[0] == 0 || bytes[0] == 1,
              bytes[0] == 1 || bytes[nonceEnd..<bodySize].allSatisfy({ $0 == 0 }),
              SHA256.hash(data: bytes[..<bodySize]).elementsEqual(bytes[bodySize..<size]) else { return nil }
        let uuid = bytes.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: 1, as: uuid_t.self) }
        return UUID(uuid: uuid)
    }

    private func readObservation(intent: UUID) async -> Observation? {
        #if UNBRAID_TESTS
        return testEngine?.observed
        #else
        // The current XPC install reply has no publication, path or manifest. Until the extension
        // can return evidence for this intent, there is no authority.
        return nil
        #endif
    }

    /// Read live identity independently of the observation, after the last suspension.
    /// This read must stay synchronous while the publication gate is held.
    private func currentEngineIdentity() -> EngineIdentity? {
        #if UNBRAID_TESTS
        return testEngine?.current
        #else
        return nil
        #endif
    }

    #if UNBRAID_TESTS
    /// Replaces only the extension transport. Store, manifest and lock checks still run.
    final class TestEngine {
        var current: EngineIdentity?
        var observed: Observation?
    }

    private var testEngine: TestEngine?

    convenience init(store: Store, directory: URL, lockIdentity: SharedLockIdentity, owner: uid_t,
                     expected: Manifest, testEngine: TestEngine) {
        self.init(store: store, directory: directory, lockIdentity: lockIdentity, owner: owner, expected: expected)
        self.testEngine = testEngine
    }
    #endif
}
