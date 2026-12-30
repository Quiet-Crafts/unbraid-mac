import CryptoKit
import Foundation

/// Whether a new engine can leave the tunnel's network settings as macOS has them. Handing them over again, even the
/// same ones, makes macOS set its network up anew, and every app hears of a network change. So they are handed over only
/// when they changed, or when the names macOS remembers may be answered differently now: handing them over is also what
/// makes it forget those.
nonisolated struct KeptSettings {
    /// What macOS is told about the tunnel.
    struct Network: Equatable {
        var mtu: Int
        var addresses: [String]
        /// Empty means everything.
        var routes: [String]
        var excluded: [String]
        var resolvers: [String]
        var search: String
    }

    /// What macOS has, nil while that isn't known.
    private var told: (network: Network, answers: String)?
    /// The answers of the configuration about to run, nil when they can't be read.
    private var answers: String?

    /// Before an engine is asked to run [config], as it will run.
    mutating func willRun(_ config: String) { answers = Self.answers(config) }

    /// True when macOS already has [network] and nothing it remembers can be wrong.
    func keeps(_ network: Network) -> Bool {
        guard let told, let answers else { return false }
        return told.network == network && told.answers == answers
    }

    /// Before the settings are handed over: until macOS confirms them, what it has isn't known.
    mutating func handingOver() { told = nil }
    mutating func handedOver(_ network: Network) { told = answers.map { (network, $0) } }

    private static let resolver = "/usr/sbin/mDNSResponder"

    /// The part of [config]'s name lookups that decides what macOS's own resolver is told, in one spelling. Left out:
    /// - rules for other programs than macOS's resolver, which asks for nearly every app and is what remembers;
    /// - rules for lookups that come in from a tunnel's far side: macOS's own come from the Mac (`tun`);
    /// - a resolver's name in the configuration. Which route it is asked through counts: another VPN's resolver can have
    ///   the same address and other answers. Another server of the same route doesn't, except where the tunnel itself
    ///   says who answers (OpenVPN, Tailscale): there any change to it counts.
    /// Names with a stand-in address are the same in both engines (they share the table), and live one second.
    static func answers(_ config: String) -> String? {
        guard let root = try? JSONSerialization.jsonObject(with: Data(config.utf8)) as? [String: Any],
              var dns = root["dns"] as? [String: Any], let servers = dns["servers"] as? [[String: Any]],
              let rules = dns["rules"] as? [[String: Any]] else { return nil }
        var named: [String: [String: Any]] = [:]
        for server in servers {
            guard let tag = server["tag"] as? String, named[tag] == nil else { return nil }
            named[tag] = server.filter { $0.key != "tag" }
            guard let through = server["endpoint"] as? String else { continue }
            let endpoints = (root["endpoints"] as? [[String: Any]] ?? []) + (root["outbounds"] as? [[String: Any]] ?? [])
            guard let endpoint = endpoints.first(where: { $0["tag"] as? String == through }),
                  let data = try? JSONSerialization.data(withJSONObject: endpoint, options: .sortedKeys) else { return nil }
            // A digest: it holds keys, which have no business here.
            named[tag]?["endpoint"] = Data(SHA256.hash(data: data)).base64EncodedString()
        }
        /// The same rule with each resolver written out in place of its name, nil for a name nothing has.
        func written(_ value: Any) -> Any? {
            if let list = value as? [Any] {
                let out = list.compactMap(written)
                return out.count == list.count ? out : nil
            }
            guard var rule = value as? [String: Any] else { return value }
            for (key, inner) in rule {
                if key == "server" {
                    guard let tag = inner as? String, let server = named[tag] else { return nil }
                    rule[key] = server
                } else {
                    guard let inner = written(inner) else { return nil }
                    rule[key] = inner
                }
            }
            return rule
        }
        let system = rules.filter { rule in
            if rule["invert"] != nil { return true }
            let from = rule["inbound"] as? [String] ?? (rule["inbound"] as? String).map { [$0] }
            guard from?.contains("tun") != false else { return false }
            // Anyone can give macOS's resolver itself a route.
            guard let programs = rule["process_path_regex"] else { return true }
            return (programs as? [String])?.contains { resolver.range(of: $0, options: .regularExpression) != nil } ?? true
        }
        guard let kept = written(system), let last = dns["final"] as? String, let final = named[last] else { return nil }
        dns["servers"] = nil
        dns["rules"] = kept
        dns["final"] = final
        guard let data = try? JSONSerialization.data(withJSONObject: dns, options: [.sortedKeys, .withoutEscapingSlashes]) else { return nil }
        return String(decoding: data, as: UTF8.self)
    }
}
