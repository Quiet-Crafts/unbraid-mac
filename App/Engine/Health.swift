import Foundation

nonisolated extension Health {
    /// STUN and HTTPS race through the tunnel, with a shared eight second budget. HTTPS asks a second site 2 s after
    /// the first, for an exit where one of them is blocked.
    static func reachable(_ tag: String, probe: Probe.Endpoint?, dns: String? = nil) async -> Bool {
        let prefix = dns ?? ""
        return await reachable(udp: true, hasDNS: !prefix.isEmpty,
                               stun: { server in await binding("\(prefix)|\(server)", tag) },
                               https: { site in await https(tag, site, probe: probe) })
    }

    /// A TLS handshake with `site` through `tag`, over the app's own way into that exit (`Probe`).
    private static func https(_ tag: String, _ site: String, probe: Probe.Endpoint?) async -> Bool {
        (try? await Probe.tls(tag: tag, host: site, timeout: 5, probe: probe)) != nil
    }

    /// The extension stops the test when its answer comes, or when this gives up (8 s, or cancelled).
    private static func binding(_ server: String, _ tag: String) async -> Bool {
        await EngineLink.call(timeout: 8) { $0.stunTest(server, outboundTag: tag, reply: $1) } ?? false
    }
}
