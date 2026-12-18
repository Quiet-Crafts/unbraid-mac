import CryptoKit
import Foundation

/// In-memory evidence from the compiler. The manifest stores only digests for credential-bearing fields.
nonisolated struct InstalledManifest: Equatable, Sendable {
    struct Digest: Equatable, Sendable {
        // The wire, checked config and retry invariant can all include the same short password.
        private static let processKey = SymmetricKey(size: .bits256)
        private let bytes: HashedAuthenticationCode<SHA256>

        init(_ data: Data, key: SymmetricKey? = nil) {
            bytes = HMAC<SHA256>.authenticationCode(for: data, using: key ?? Self.processKey)
        }
        init(_ text: String) { self.init(Data(text.utf8)) }

        static func == (lhs: Self, rhs: Self) -> Bool {
            // Both codes are always 32 bytes. Compare every byte, regardless of where they differ.
            var difference: UInt8 = 0
            for (left, right) in zip(lhs.bytes, rhs.bytes) { difference |= left ^ right }
            return difference == 0
        }
    }

    struct Member: Equatable, Sendable {
        let relay: Digest
        let peer: Digest
    }

    /// WireGuard tag to every route ID sharing it, including aliases without a separate endpoint in the JSON.
    let groups: [String: [String: Member]]
    let blocked: Set<String>
    let checkedDigest: Digest
    /// Complete WireGuard endpoint and Shadowsocks/VMess outbound objects, indexed by tag. Each hop is separate.
    let wire: [String: Digest]
    /// Digest of the checked config with only Shadowsocks detour addresses and ports removed.
    let retryInvariant: Digest

    func groupTag(for routes: Set<String>) -> String? {
        guard !routes.isEmpty, blocked.isDisjoint(with: routes) else { return nil }
        let matches = groups.filter { Set($0.value.keys) == routes }.keys
        return matches.count == 1 ? matches.first : nil
    }

    /// A retry changes the address or port of one group's Shadowsocks hop on the same relay.
    func permitsShadowsocksRetry(to next: Self, routes: Set<String>) -> Bool {
        guard let tag = groupTag(for: routes), groups == next.groups, blocked == next.blocked,
              retryInvariant == next.retryInvariant else { return false }
        let hop = "ss-\(tag)"
        guard let before = wire[hop], let after = next.wire[hop], before != after else { return false }
        return wire.filter { $0.key != hop } == next.wire.filter { $0.key != hop }
    }
}
