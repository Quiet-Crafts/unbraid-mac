import Foundation

/// Whether a tunnel still carries traffic: a STUN binding round trip (a ~100-byte UDP query) through it to both STUN
/// servers at once, then HTTPS if neither has answered after 3 s. Health.kt, ported.
nonisolated enum Health {
    private static let servers = ["stun.l.google.com:19302", "stun.cloudflare.com:3478"]
    static let sites = ["www.google.com", "www.cloudflare.com"]

    /// STUN and HTTPS race through the tunnel, with a shared eight second budget. HTTPS asks a second site 2 s after
    /// the first, for an exit where one of them is blocked. A UDP tunnel waits 3 s even without a DNS address to run
    /// STUN with; only a TCP-only tunnel starts HTTPS at once.
    static func reachable(udp: Bool, hasDNS: Bool = true, stun: @escaping @Sendable (String) async -> Bool,
                          https: @escaping @Sendable (String) async -> Bool) async -> Bool {
        await withTaskGroup(of: Int.self) { group in
            if udp && hasDNS {
                for server in servers {
                    group.addTask { await stun(server) ? 1 : 0 }
                }
            }
            for (i, site) in sites.enumerated() {
                group.addTask {
                    let wait = (udp ? 3 : 0) + i * 2
                    if wait > 0 {
                        do { try await Task.sleep(for: .seconds(wait)) } catch { return 0 }
                    }
                    return await https(site) ? 1 : 0
                }
            }
            group.addTask {
                try? await Task.sleep(for: .seconds(8))
                return -1
            }
            while let result = await group.next() {
                if result == 1 { group.cancelAll(); return true }
                if result == -1 { group.cancelAll(); return false }
                // The timeout task ends the race even when the other requests remain in flight.
                if Task.isCancelled { group.cancelAll(); return false }
            }
            return false
        }
    }
}
