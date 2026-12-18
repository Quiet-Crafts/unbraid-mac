import Foundation
import Network

/// Compatibility of this probe on the authenticated connection only. A matching reply carries no renewal authority.
@objc nonisolated protocol RenewalCompatibilityXPC {
    func renewalCompatibility(_ nonce: String, version: Int, reply: @escaping (String?, Int) -> Void)
}

nonisolated enum RenewalCompatibility {
    static let version = 1

    static func response(to nonce: String, version requestedVersion: Int, sessionOpen: Bool) -> (String?, Int) {
        guard sessionOpen, requestedVersion == version, nonce.utf8.count == 36,
              UUID(uuidString: nonce)?.uuidString == nonce else { return (nil, 0) }
        return (nonce, version)
    }

    static func matches(_ echo: String?, version replyVersion: Int, nonce: UUID) -> Bool {
        replyVersion == version && echo == nonce.uuidString
    }
}

nonisolated enum InstalledSetupWire {
    static let version = "1"

    static func reply(stamp: InstallStamp?, revision: String?) -> [String: String] {
        guard let stamp, let revision else { return ["version": version] }
        return ["version": version, "processSession": stamp.processSession.uuidString,
                "starts": String(stamp.starts), "revision": revision]
    }
}

/// What the app may ask the extension over XPC. The engine and its command client live in the extension only (the app
/// links no engine): each method runs one libbox command there and answers in plain values. One connection per call
/// or subscription: streams come back through `EngineEventsProtocol`, exported by the app on that connection, and
/// invalidating the connection stops whatever it started.
@objc nonisolated protocol CommandXPCProtocol: RenewalCompatibilityXPC {
    /// Whether the engine accepts a compiled configuration: nil, or its reason (redacted). Works while stopped.
    func checkConfig(_ json: String, reply: @escaping (String?) -> Void)
    /// Checks a compiled configuration and keeps it for the next start or reload, which name it by the token in the
    /// reply ("token", "revision"; or "error", redacted, with "foreign" when another user's engine runs). Works while
    /// stopped. `search`: the tailnet's search domain for the tunnel's resolver, applied with the configuration (a reload
    /// changes it without a restart); "" for none, nil to keep reading it from the VPN profile as older versions did.
    /// `setup`: the setup stamp it was built from (`SetupStamp`), sealed with it when it persists.
    func stageConfig(_ json: String, search: String?, persist: Bool, setup: String, reply: @escaping ([String: String]) -> Void)
    /// Seals a configuration as this user's copy for unattended starts without running it (a pause runs another one), while
    /// this user's engine runs. "durable": its revision, sealed. Otherwise "error" (redacted), with "foreign" when
    /// another user's engine runs, and "invalid" when the previous copy was already withdrawn: then nothing starts
    /// unattended until a later seal succeeds.
    func sealConfig(_ json: String, search: String?, setup: String, reply: @escaping ([String: String]) -> Void)
    /// The setup changed: [stamp] is the latest one for this user, and [fallback] that setup's credential-free fallback
    /// (`ConfigVet.isFallback`; "" for none). From now on an unattended start runs this user's sealed copy only if it
    /// carries [stamp], else the fallback (`SetupStamp.unattended`). Works while stopped. "result": "ok", or "error"
    /// (redacted). Never once [deadline] (system uptime, `DispatchTime.uptimeNanoseconds`) has passed: the app has given up
    /// by then and may have noted a newer one, which a late older note must not replace.
    func noteSetup(_ stamp: String, fallback: String, before deadline: UInt64, reply: @escaping ([String: String]) -> Void)
    /// Seals a configuration that can use no account and lets traffic out as Direct does (`ConfigVet.isFallback`) as this
    /// user's copy, in place of one a sign-out or erase removed while Connect on Demand couldn't be turned off, so what it
    /// starts keeps the Mac online. Never over a copy an unattended start runs, nor over another user's, and not while
    /// another user's engine runs; no engine needed. "durable" and "seal": its revision and sealing. "kept": left as it is.
    /// Otherwise "error" (redacted), with "foreign" when another user's engine runs. Never once [deadline] (system uptime,
    /// `DispatchTime.uptimeNanoseconds`) has passed: the app has given up waiting by then, and may already have found none.
    func sealFallback(_ json: String, before deadline: UInt64, reply: @escaping ([String: String]) -> Void)
    /// Drops this user's fallback once Connect on Demand is off: only the very one sealed as [expected] ("seal" in
    /// `revisions`). "result": "ok", "kept" (anything else is there, or it can't be told) or "failed".
    func dropFallback(_ expected: String, reply: @escaping ([String: String]) -> Void)
    /// The revisions of the configuration the engine runs ("running") and of the sealed copy an unattended start would
    /// run ("durable"), each only when it is this user's; absent otherwise. "foreign": the engine runs for another user on
    /// this Mac. "fallback-running", "fallback-durable": this user's engine runs, or their sealed copy is, the fallback
    /// (`sealFallback`).
    func revisions(reply: @escaping ([String: String]) -> Void)
    /// One versioned observation of the running owner's committed install. No install fields while unavailable.
    func installedSetup(reply: @escaping ([String: String]) -> Void)
    /// "foreign" when the engine runs for another user on this Mac; answered at once, never queued behind engine work.
    func ownership(reply: @escaping ([String: String]) -> Void)
    /// A single-use token for one Tailscale reset message ("token"), which removes only what is this user's. While another
    /// user's engine runs, the extension removes this user's own identity at once instead ("done").
    func authorizeReset(reply: @escaping ([String: String]) -> Void)
    /// Available with "unused-identity-reset" in revisions. Removes only the caller's unused Tailscale identity.
    func resetUnusedIdentity(_ engine: Int, before deadline: UInt64, reply: @escaping ([String: String]) -> Void)
    /// Drops this user's sealed copy and anything they staged. [expected]: the sealing of it the app last heard of
    /// (`revisions`' "seal", "none" for none): a copy sealed since is newer than the request, and stays. "result": "ok" (dropped,
    /// none, or one that can't be read now and is never started as this user's), "foreign" (the sealed copy is another
    /// user's), "superseded" (a newer copy of theirs is sealed), "suppressed" (not removed, only kept from starting as
    /// theirs: still owed) or "failed".
    func forgetSealed(_ expected: String, reply: @escaping ([String: String]) -> Void)
    /// Connection events and status ticks every `interval` ns (debug builds: engine logs too). False: not subscribed.
    /// `sites`: the addresses of the running setup's websites that carry traffic (`SiteMatch.accepted`, else refused); a
    /// connection to one of them names that address, and only that (`EngineWire.Connection.site`). The app subscribes
    /// only while statistics are on.
    func subscribeStats(interval: Int64, logs: Bool, sites: [String], reply: @escaping (Bool) -> Void)
    /// Same stream with the running setup's DNS rule endings and their eligibility.
    func subscribeStats(interval: Int64, logs: Bool, sites: [String], rules: Data, reply: @escaping (Bool) -> Void)
    /// Tailscale status updates. False: not subscribed.
    func subscribeTailscale(reply: @escaping (Bool) -> Void)
    /// One verified ping per connection. Invalidating the connection also stops the attempt.
    func startTailscalePing(_ peer: String, address: String, reply: @escaping (Bool) -> Void)
    func stopTailscalePing(reply: @escaping () -> Void)
    /// One STUN binding through `outboundTag`: true on the first external address or result, false on an error.
    func stunTest(_ server: String, outboundTag: String, reply: @escaping (Bool) -> Void)
    /// Tailscale changes run one at a time, in the order they arrive, whichever connection sent them; closing the
    /// connection cancels one still waiting for the engine.
    func tailscaleLogout(_ endpointTag: String, reply: @escaping (Bool) -> Void)
    func setTailscaleExitNode(_ endpointTag: String, stableID: String, reply: @escaping (Bool) -> Void)
}

/// The app's side of a subscription: what the engine streams, encoded as `EngineWire` values.
@objc nonisolated protocol EngineEventsProtocol {
    func connectionEvents(_ data: Data)
    func status()
    func logs(_ lines: [String])
    func tailscale(_ data: Data)
    @objc optional func tailscalePing(_ data: Data)
    /// The stream ended without being stopped.
    func lost()
}

nonisolated struct TsPingTarget: Equatable, Sendable {
    let peer: String
    let address: String
}

/// Values on the dedicated ping connection. Engine errors stay inside the extension.
nonisolated enum TsPingWire: Codable, Equatable, Sendable {
    case reply(ms: Int, direct: Bool, peerRelay: String, region: String)
    case failed
    case cancelled
    case timeout
}

/// The values streamed from the extension to the app.
nonisolated enum EngineWire {
    struct Events: Codable, Sendable {
        var reset: Bool
        var list: [Event]
    }

    struct Event: Codable, Sendable {
        enum Kind: UInt8, Codable, Sendable { case new, update, closed }
        var kind: Kind
        var id: String
        var deltaUp: Int64
        var deltaDown: Int64
        /// Nil when the engine sent no connection with the event.
        var connection: Connection?
    }

    struct DnsRuleMatch: Codable, Equatable, Sendable {
        enum Kind: String, Codable, Sendable { case manual, tailnet }
        let ending: String
        let kind: Kind
    }

    struct StatsRules: Codable, Equatable, Sendable {
        struct Entry: Codable, Equatable, Sendable {
            let ending: String
            /// Nil for a matching rule that refuses the name.
            let kind: DnsRuleMatch.Kind?
            var excluding: String? = nil
        }

        var tailnetDomains: [String] = []
        var entries: [Entry] = []

        static func accepted(_ data: Data) -> Self? {
            // At most 32 manual rules and 64 tailnet routes of each sort (forward and reverse).
            guard data.count <= 100_000, let rules = try? JSONDecoder().decode(Self.self, from: data),
                  rules.tailnetDomains.count <= 2, rules.tailnetDomains.allSatisfy(validEnding),
                  rules.entries.count <= 160,
                  rules.entries.allSatisfy({ entry in
                      validEnding(entry.ending) && (entry.excluding.map { validEnding($0) && $0.hasSuffix("." + entry.ending) } ?? true)
                  }) else { return nil }
            return rules
        }

        private static func validEnding(_ name: String) -> Bool {
            !name.isEmpty && name.utf8.count <= 253 &&
                name.split(separator: ".", omittingEmptySubsequences: false).allSatisfy {
                    $0.wholeMatch(of: /[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?/) != nil
                }
        }

        /// MagicDNS takes priority. A carve-out skips that rule, while a refusal wins over any shorter match.
        func answer(_ name: String) -> DnsRuleMatch? {
            guard !entries.isEmpty else { return nil }
            var host = name.lowercased()[...]
            while host.hasSuffix(".") { host = host.dropLast() }
            guard !host.isEmpty, IPv4Address(String(host)) == nil else { return nil }
            func matches(_ ending: String) -> Bool { host == ending || host.hasSuffix("." + ending) }
            guard !tailnetDomains.contains(where: matches) else { return nil }
            let candidates = entries.lazy.filter { matches($0.ending) && !($0.excluding.map(matches) ?? false) }
            guard let entry = candidates.max(by: { $0.ending.count < $1.ending.count }), let kind = entry.kind else { return nil }
            return DnsRuleMatch(ending: entry.ending, kind: kind)
        }

        func attribution(domain: String, destination: String, sites: [String], own: Bool = false)
            -> (site: String?, rule: DnsRuleMatch?) {
            guard !own, !entries.isEmpty || !sites.isEmpty else { return (nil, nil) }
            let name = SiteMatch.name(domain: domain, destination: destination)
            if let rule = answer(name) { return (nil, rule) }
            return (SiteMatch.match(name, sites), nil)
        }
    }

    struct Connection: Codable, Sendable {
        var up: Int64
        var down: Int64
        var path: String
        var chain: [String]
        var inbound: String
        var createdAt: Int64
        var closedAt: Int64
        /// The website rule the connection belongs to: one of the addresses the subscription was given, never the name
        /// that was looked up. Nil for every other connection.
        var site: String? = nil
        /// The local DNS rule that answered: its configured ending and kind only.
        var dnsRule: DnsRuleMatch? = nil
        /// Debug builds only, for the engine trace: network, destination, domain, rule and outbound.
        var trace: String?
    }

    struct Tailscale: Codable, Sendable {
        struct Node: Codable, Sendable {
            var name: String
            var ip: String
            var online: Bool
            var id: String
            /// The exit node in use.
            var exit = false
        }

        /// The node identity in the Tailscale state the extension has sealed for this user: present only once the
        /// state holding the node key is stored for good, and while it is the state the engine runs with.
        struct SealedIdentity: Codable, Sendable, Equatable {
            /// Hex SHA-256 over the user, the control server and the node's public key: the same value means the same
            /// enrolment, for this user and server.
            var id: String
            /// The control server the node is enrolled with, as tsnet records it (Tailscale's own is
            /// "https://controlplane.tailscale.com").
            var control: String
            /// This engine read that identity back from the sealed state (it started, or reloaded, with it), rather
            /// than only writing it.
            var restored: Bool
        }

        var authURL: String?
        var backendState: String
        var suffix: String
        /// Peers offering themselves as exit nodes, sorted by name.
        var nodes: [Node]
        /// The stable id of the exit node in use, also when it isn't among `nodes`; nil for none.
        var exitNode: String?
        var sealed: SealedIdentity?
        /// Optional for wire compatibility. The extension sends its C-6 reads as separate TailscaleDNS frames.
        var dnsConfig: String?
    }

    /// A DNS-only message on the authorized Tailscale stream. Today's status decoder ignores it because it has no
    /// backend state, suffix or nodes. An absent field means the sender provided no observation.
    struct TailscaleDNS: Codable, Sendable {
        let dnsConfig: String?

        init(report: String?) {
            dnsConfig = report.flatMap { $0.isEmpty ? nil : $0 } ?? #"{"available":false}"#
        }
    }
}

nonisolated extension EngineWire.Tailscale.Node {
    /// `exit` is absent from what an older extension sends: not in use, rather than no status at all.
    init(from decoder: Decoder) throws {
        enum Key: String, CodingKey { case name, ip, online, id, exit }
        let c = try decoder.container(keyedBy: Key.self)
        self.init(name: try c.decode(String.self, forKey: .name), ip: try c.decode(String.self, forKey: .ip), online: try c.decode(Bool.self, forKey: .online),
                  id: try c.decode(String.self, forKey: .id), exit: try c.decodeIfPresent(Bool.self, forKey: .exit) ?? false)
    }
}

/// A single pass over the engine's iterators. Exit selection and the private directory have
/// different visibility rules, and only the former belongs in ordinary Tailscale status.
nonisolated extension EngineWire {
    struct DevicePeer: Sendable {
        var id, host, dns, os: String
        var ips: [String]
        var online: Bool
        var lastSeen: Int64
        var exitOption, exit, sharee: Bool

        var name: String { host.isEmpty ? String(dns.split(separator: ".").first ?? "") : host }
        var device: Devices.Device? {
            guard !id.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return nil }
            let domain = String(dns.reversed().drop(while: { $0 == "." }).reversed())
            return .init(id: id, name: name, os: os, dns: domain.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : domain,
                         ipv4: ips.first { !$0.contains(":") }, ipv6: ips.first { $0.contains(":") },
                         online: online, lastSeen: lastSeen, exitOption: exitOption)
        }
    }

    struct DeviceGroup: Sendable {
        var login, display: String
        var peers: [DevicePeer]
    }

    struct DeviceSnapshot: Sendable {
        var state: String
        var me: DevicePeer?
        var groups: [DeviceGroup]
        var network: String

        var nodes: [Tailscale.Node] {
            groups.flatMap(\.peers).compactMap { peer -> Tailscale.Node? in
                guard peer.exitOption, let ip = peer.ips.first else { return nil }
                return .init(name: peer.name, ip: ip, online: peer.online, id: peer.id, exit: peer.exit)
            }.sorted { $0.name.lowercased() < $1.name.lowercased() }
        }

        var devices: Devices? {
            guard state == "Running" else { return nil }
            let local = me?.device
            let owners = groups.compactMap { group -> Devices.Owner? in
                let peers = group.peers.compactMap { peer in
                    peer.sharee || peer.id == local?.id ? nil : peer.device
                }.sorted { a, b in a.online != b.online ? a.online : a.name.lowercased() < b.name.lowercased() }
                guard !peers.isEmpty else { return nil }
                let label = [group.login, group.display].first { !$0.isEmpty }
                return .init(label: label, devices: peers)
            }.sorted { a, b in
                if a.devices.count != b.devices.count { return a.devices.count > b.devices.count }
                return (a.label ?? "Other devices") < (b.label ?? "Other devices")
            }
            return Devices(me: local, owners: owners, network: network.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : network)
        }
    }

    struct Devices: Codable, Equatable, Sendable {
        struct Device: Codable, Equatable, Sendable {
            var id, name, os: String
            var dns, ipv4, ipv6: String?
            var online: Bool
            var lastSeen: Int64
            var exitOption: Bool
        }
        struct Owner: Codable, Equatable, Sendable {
            var label: String?
            var devices: [Device]
        }
        var me: Device?
        var owners: [Owner]
        var network: String?
    }

    /// The status stream previously carried only JSON objects. Older receivers ignore
    /// this tagged frame. An empty directory is distinct from a request to clear it.
    struct DeviceEvent: Codable, Sendable {
        static let tag: UInt8 = 1
        var devices: Devices?
        static func decode(_ packet: Data) -> Self? {
            guard packet.first == tag else { return nil }
            return try? JSONDecoder().decode(Self.self, from: packet.dropFirst())
        }
    }

    struct DeviceFeed {
        private var last: Devices?
        mutating func update(_ value: Devices?) -> Data? {
            guard value != last, let body = try? JSONEncoder().encode(DeviceEvent(devices: value)) else { return nil }
            last = value
            return Data([DeviceEvent.tag]) + body
        }
    }
}

/// A sign-out invalidates the directory even if its status subscription is still finishing.
nonisolated struct TsDeviceSlot: Sendable {
    private(set) var epoch = 0
    private(set) var presentationEpoch = 0
    private(set) var devices: EngineWire.Devices?

    mutating func clear() {
        epoch += 1
        presentationEpoch += 1
        devices = nil
    }

    mutating func receive(_ value: EngineWire.Devices?, epoch: Int, running: Bool) {
        guard epoch == self.epoch else { return }
        let current = running ? value : nil
        // A temporary loss revokes rendered actions without retiring the engine subscription.
        if current == nil, devices != nil { presentationEpoch += 1 }
        devices = current
    }
}
