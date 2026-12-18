import CryptoKit
import Darwin
import Foundation

/// App-side storage for one published Mullvad group. The caller supplies the selection from the verified seal.
nonisolated struct PublishedSlot: Sendable {
    struct Selection: Equatable, Sendable {
        let nonce: UUID
        let digest: Data
        let groupDigest: Data
    }

    struct Record: Codable, Sendable {
        fileprivate let version: Int
        let nonce: UUID
        let groupDigest: Data
        /// The recorded setup, account fingerprints and links keyed by the route IDs of this group.
        let running: Running.State

        init(nonce: UUID, groupDigest: Data, running: Running.State) {
            self.version = 1
            self.nonce = nonce
            self.groupDigest = groupDigest
            self.running = .init(setup: Running.recorded(running.setup), links: running.links, accounts: running.accounts)
        }

        fileprivate var valid: Bool {
            guard version == 1, groupDigest.count == SHA256.byteCount,
                  running.setup.disguiseMode("mullvad") == .shadowsocks, !running.links.isEmpty,
                  let accounts = running.accounts, accounts["mullvad"] != nil,
                  accounts.values.allSatisfy({ $0.utf8.count == 64 && $0.utf8.allSatisfy(Self.hexDigit) }) else { return false }
            let routes = running.setup.routes
            return running.links.allSatisfy { id, link in
                let matches = routes.filter { $0.id == id }
                guard matches.count == 1, let route = matches.first, !route.imported, route.loc.provider == "mullvad",
                      case .wg(_, let peer, _, _) = link else { return false }
                return peer.hasUsableSsHop
            }
        }

        private static func hexDigit(_ byte: UInt8) -> Bool {
            (48...57).contains(byte) || (97...102).contains(byte)
        }
    }

    let vault: Sealed

    /// Seal and verify a private staging file before exposing the final name. An occupied slot always wins.
    /// If syncing the final name fails, leave it in place for reconciliation and return no selection.
    func write(_ record: Record) -> Selection? {
        let encoder = Setup.trustedEncoder()
        encoder.outputFormatting = [.sortedKeys]
        guard let bytes = try? encoder.encode(record), let decoded = Self.decode(bytes),
              decoded.running.links == record.running.links else { return nil }
        let digest = Data(SHA256.hash(data: bytes))
        let name = Self.name(digest)
        let staging = "published-preparing-\(UUID().uuidString).bin"
        let source = vault.dir.appending(path: staging)
        let target = vault.dir.appending(path: name)
        defer { try? FileManager.default.removeItem(at: source) }
        guard vault.write(staging, bytes), let snapshot = try? vault.openSnapshot(staging), snapshot.plaintext == bytes
        else { return nil }
        #if UNBRAID_TESTS
        PublicationTestBoundary.hit(.beforeSlotRename)
        #endif
        guard renameatx_np(AT_FDCWD, source.path, AT_FDCWD, target.path, UInt32(RENAME_EXCL)) == 0 else { return nil }
        #if UNBRAID_TESTS
        PublicationTestBoundary.hit(.afterSlotRename)
        #endif
        guard vault.syncDirectory(), vault.contains(snapshot, named: name) else { return nil }
        return Selection(nonce: record.nonce, digest: digest, groupDigest: record.groupDigest)
    }

    /// Check publication on both sides of the read. The exact slot is the only possible source of links.
    func read(_ selected: Selection?, current: () -> Selection?) -> Record? {
        guard let selected, selected.digest.count == SHA256.byteCount, current() == selected,
              let bytes = try? vault.open(Self.name(selected.digest)), Data(SHA256.hash(data: bytes)) == selected.digest,
              let record = Self.decode(bytes), record.nonce == selected.nonce, record.groupDigest == selected.groupDigest,
              current() == selected else { return nil }
        return record
    }

    private static func name(_ digest: Data) -> String {
        "published-\(digest.map { String(format: "%02x", $0) }.joined()).bin"
    }

    private static func decode(_ bytes: Data) -> Record? {
        guard let record = try? SavedDecoding.$strict.withValue(true, operation: {
            try Setup.trustedDecoder().decode(Record.self, from: bytes)
        }), record.valid else { return nil }
        return record
    }
}
