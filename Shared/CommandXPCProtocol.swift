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
    /// The same for rules that let a browser out (`letOut`), with what runs in their place once that ends.
    func stageConfig(_ json: String, back: String, search: String?, persist: Bool, setup: String, reply: @escaping ([String: String]) -> Void)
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
    /// "Let devices reach this Mac", this user's saved choice: "on" ("1" or "0") and, once the node has reported it,
    /// "address" (its tailnet IPv4). Works while stopped.
    func inbound(reply: @escaping ([String: String]) -> Void)
    /// Saves the choice, decided [at] (system uptime, `DispatchTime.uptimeNanoseconds`): a later Off always wins. Off
    /// shuts the way in at once, before the answer. "result": "ok" or "failed".
    func setInbound(_ on: Bool, at: UInt64, reply: @escaping ([String: String]) -> Void)
    /// Opens the way in (`Inbound.Open`, as JSON) for as long as this connection lasts: false when the engine, the
    /// choice or the node don't fit it.
    func openInbound(_ request: Data, reply: @escaping (Bool) -> Void)
    /// The app quits: what this connection opened stays open for half a minute after it ends, for the next app that asks for
    /// the very same (`Inbound.Held`). Everything else still closes it at once.
    func quitInbound(reply: @escaping () -> Void)
    /// "Send and receive files", this user's saved choice: "on" ("1" or "0"). Works while stopped.
    func files(reply: @escaping ([String: String]) -> Void)
    /// Saves the choice, decided [at] (system uptime, `DispatchTime.uptimeNanoseconds`): a later Off always wins. Off
    /// closes the engine's receive gate and deletes what wasn't moved, before the answer. "result": "ok" or "failed".
    func setFiles(_ on: Bool, at: UInt64, reply: @escaping ([String: String]) -> Void)
    /// The next finished file for the user whose engine runs, as a read-only handle with "id", "name", "sender" and
    /// "size" as plain data, leaving out the ids in [skip] (files the app can't take now). No handle: none. "removed":
    /// how many were deleted unsaved after a day, told once. The app never names a path.
    func nextFile(_ skip: [String], reply: @escaping (FileHandle?, [String: String]) -> Void)
    /// The file [id] stands for is in the user's Downloads: the extension deletes its copy.
    func fileSaved(_ id: String, reply: @escaping (Bool) -> Void)
    /// Only ranges and display kinds cross to the extension. An empty choice is Off.
    func localNetworks(reply: @escaping ([String: String]) -> Void)
    func setLocalNetworks(_ networks: [String: String], at: UInt64, reply: @escaping ([String: String]) -> Void)
    /// Only the caller's selected account. The program shown by the check must still own the port at Add.
    func serveList(_ account: String, reply: @escaping ([String: String]) -> Void)
    func serveCheck(_ account: String, target: Int, reply: @escaping ([String: String]) -> Void)
    func serveAdd(_ account: String, target: Int, web: Bool, shown: String, at: UInt64, reply: @escaping ([String: String]) -> Void)
    func serveChange(_ account: String, entry: Data, action: String, at: UInt64, reply: @escaping ([String: String]) -> Void)
    /// "Offer this Mac as an exit node", this user's saved choice: "on" ("1" or "0"). Works while stopped.
    func exitNode(reply: @escaping ([String: String]) -> Void)
    /// Saves the choice, decided [at] (system uptime, `DispatchTime.uptimeNanoseconds`): a later Off always wins. Off
    /// closes the engine's sharing gate at once, before the answer. "result": "ok" or "failed".
    func setExitNode(_ on: Bool, at: UInt64, reply: @escaping ([String: String]) -> Void)
    /// "foreign" when the engine runs for another user on this Mac; answered at once, never queued behind engine work.
    func ownership(reply: @escaping ([String: String]) -> Void)
    func selectSharingAccount(_ account: String, reply: @escaping ([String: String]) -> Void)
    /// A single-use token for one Tailscale reset message ("token"), which removes only what is this user's. While another
    /// user's engine runs, the extension removes this user's own identity at once instead ("done").
    func authorizeReset(_ account: String, reply: @escaping ([String: String]) -> Void)
    /// Available with "unused-identity-reset" in revisions. Removes only the caller's unused Tailscale identity.
    func resetUnusedIdentity(_ engine: Int, account: String, before deadline: UInt64, reply: @escaping ([String: String]) -> Void)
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
    /// A single snapshot from this user's running engine, or nil when unavailable.
    @objc optional func netbirdStatus(reply: @escaping (Data?) -> Void)
    /// One peer address and timeout. The reply is milliseconds, or nil when unavailable.
    @objc optional func netbirdPing(_ address: String, timeoutMs: Int32, reply: @escaping (NSNumber?) -> Void)
    /// The reply accepts a sign-in. Its page and outcome are events on this connection, even when the VPN is off.
    @objc optional func startNetbirdSignIn(_ url: String, privateKey: String, hostname: String, reply: @escaping (Bool) -> Void)
    @objc optional func cancelNetbirdSignIn(reply: @escaping () -> Void)
    @objc optional func netbirdSignOut(_ url: String, privateKey: String, reply: @escaping (Bool) -> Void)
    /// One STUN binding through `outboundTag`: true on the first external address or result, false on an error.
    func stunTest(_ server: String, outboundTag: String, reply: @escaping (Bool) -> Void)
    /// Hands memory the engine no longer uses back to macOS, after a speed test. Nothing is stopped.
    func releaseMemory(reply: @escaping (Bool) -> Void)
    /// Tailscale changes run one at a time, in the order they arrive, whichever connection sent them; closing the
    /// connection cancels one still waiting for the engine.
    func tailscaleLogout(_ endpointTag: String, reply: @escaping (Bool) -> Void)
    func setTailscaleExitNode(_ endpointTag: String, stableID: String, reply: @escaping (Bool) -> Void)
    /// "Pause on trusted Wi-Fi": which network the extension sees now (0 for another user's engine), then the app's word
    /// on it, for the home tunnel `home` (`WifiTrustGate`). The word lasts at most as long as this connection. Answers whether the running engine
    /// goes by it.
    func wifiEpoch(reply: @escaping (Int) -> Void)
    func vouchWifi(_ epoch: Int, home: String, interface: String, trusted: Bool, reply: @escaping (Bool) -> Void)
    /// "Send and receive files": send `files` (handles the app opened read-only) to the Tailscale device `peer`. Answers
    /// "ok" once the send runs, or a `Taildrop.SendRefusal`; progress and the end come as `fileSend` events. The send
    /// lasts at most as long as this connection.
    func sendFiles(_ files: [FileHandle], names: [String], sizes: [Int64], peer: String, reply: @escaping (String) -> Void)
    func cancelFileSend(reply: @escaping (Bool) -> Void)
    /// The app is about to let the person's browser connect directly while a Tailscale sign-in waits. It ends with this
    /// connection, at the latest once `LetOut.limit` has passed: rules with that exception are refused from then on, and
    /// if they still run, the ones given with them (`stageConfig(_:back:…)`) take their place.
    func letOut(reply: @escaping (Bool) -> Void)
}

/// What connects directly until its person is signed in: a browser for Tailscale, the sign-in's own hosts for NetBird.
nonisolated enum LetOut {
    /// Seconds from the person's yes, by the clock: a sleeping Mac doesn't stretch it.
    static let limit = 600

    /// What the extension keeps of it.
    struct Hold {
        /// The app's connection it lasts as long as, and whose app that is; nil once it ended.
        private(set) var grant: (id: UUID, uid: uid_t)?
        /// While what runs lets the browser out: the same rules with it back on its route.
        private(set) var back: String?

        /// False while an earlier one lasts or its browser is still out: that one goes back first.
        mutating func begin(_ id: UUID, uid: uid_t) -> Bool {
            guard grant == nil, back == nil else { return false }
            grant = (id, uid)
            return true
        }
        /// Whether [uid]'s rules may run: those that let a browser out ([back]) only while it lasts, however long ago
        /// they were handed over.
        func allows(_ back: String?, uid: uid_t) -> Bool { back == nil || grant?.uid == uid }
        /// Other rules run now.
        mutating func runs(_ back: String?) { self.back = back }
        /// False for one that isn't the current one.
        mutating func end(_ id: UUID) -> Bool {
            guard grant?.id == id else { return false }
            grant = nil
            return true
        }
    }
}

nonisolated enum CommandInterface {
    /// Both ends: a list of open files crosses only when the interface says it may.
    static func make() -> NSXPCInterface {
        let interface = NSXPCInterface(with: CommandXPCProtocol.self)
        let classes = NSSet(array: [NSArray.self, FileHandle.self]) as! Set<AnyHashable>
        interface.setClasses(classes, for: #selector(CommandXPCProtocol.sendFiles(_:names:sizes:peer:reply:)), argumentIndex: 0, ofReply: false)
        return interface
    }
}

/// The app's side of a subscription: what the engine streams, encoded as `EngineWire` values.
@objc nonisolated protocol EngineEventsProtocol {
    func connectionEvents(_ data: Data)
    func status()
    func logs(_ lines: [String])
    func tailscale(_ data: Data)
    @objc optional func tailscalePing(_ data: Data)
    @objc optional func netbirdSignIn(_ data: Data)
    /// A `Taildrop.SendState` of the send this connection asked for.
    @objc optional func fileSend(_ data: Data)
    /// The stream ended without being stopped.
    func lost()
}

nonisolated enum NetbirdSignInWire: Codable, Equatable, Sendable {
    case page(url: String, code: String)
    case finished(Bool)
    case failed(Failure)

    enum Failure: String, Codable, Sendable {
        case unsupported, differentUser, expired, needsHTTPS, untrustedCertificate, unreachable, refusedKey, other

        init(_ error: String) {
            if error.contains("doesn't offer browser sign-in") { self = .unsupported }
            else if error.contains("already registered by a different") { self = .differentUser }
            else if error.contains("page expired") || error.contains("expired_token") { self = .expired }
            else if error.contains("needs HTTPS") { self = .needsHTTPS }
            else if error.contains("certificate not trusted") { self = .untrustedCertificate }
            else if error.contains("reach the management server") || error.contains("ask the management server") { self = .unreachable }
            else if error.contains(#/setup key (is|was|has) /#) { self = .refusedKey }
            else { self = .other }
        }
    }
}

nonisolated enum NetbirdRequest {
    static func server(_ input: String) -> String? {
        let text = input.trimmingCharacters(in: .whitespacesAndNewlines)
        let origin = text.hasSuffix("/") ? String(text.dropLast()) : text
        guard origin.utf8.count <= 2_048, !origin.hasSuffix(":"), !origin.contains("\\"),
              origin.rangeOfCharacter(from: .whitespacesAndNewlines.union(.controlCharacters)) == nil,
              var parts = URLComponents(string: origin), parts.scheme?.lowercased() == "https",
              let host = parts.percentEncodedHost, !host.isEmpty, !host.contains("%"),
              parts.user == nil, parts.password == nil, parts.percentEncodedPath.isEmpty,
              parts.query == nil, parts.fragment == nil,
              parts.port.map({ (1...65_535).contains($0) }) ?? true else { return nil }
        parts.scheme = "https"
        return parts.string
    }

    static func validKey(_ key: String) -> Bool {
        key.utf8.count == 44 && Data(base64Encoded: key)?.count == 32
    }

    static func canPing(_ address: String, timeoutMs: Int32) -> Bool {
        (1...2_000).contains(timeoutMs) && address.utf8.count <= 45 && !address.contains("%") &&
            (IPv4Address(address) != nil || IPv6Address(address) != nil)
    }
}

nonisolated enum NetbirdNetworkChange {
    enum Event { case path, wake }

    static func shouldNotify(_ event: Event, hasListener: Bool, stopping: Bool, pathUpdatedSinceSleep: Bool) -> Bool {
        hasListener && !stopping && (event == .path || !pathUpdatedSinceSleep)
    }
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
        /// Set for a rule asked through the default route ("exit"); optional for older senders.
        var via: String? = nil
    }

    struct StatsRules: Codable, Equatable, Sendable {
        struct Entry: Codable, Equatable, Sendable {
            let ending: String
            /// Nil for a matching rule that refuses the name.
            let kind: DnsRuleMatch.Kind?
            var excluding: String? = nil
            var via: String? = nil
        }

        var tailnetDomains: [String] = []
        var entries: [Entry] = []

        /// Nothing to tell the extension: Tailscale's domains alone still tell its peers from NetBird's.
        var isEmpty: Bool { entries.isEmpty && tailnetDomains.isEmpty }

        /// 32 manual rules, and from Tailscale and NetBird as many names of each sort (forward and reverse) as a configuration takes.
        static let most = 32 + 4 * ConfigVet.maxTailnetNames

        static func accepted(_ data: Data) -> Self? {
            guard data.count <= most * 625, let rules = try? JSONDecoder().decode(Self.self, from: data),
                  rules.tailnetDomains.count <= 2, rules.tailnetDomains.allSatisfy(validEnding),
                  rules.entries.count <= most,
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

        /// With NetBird beside Tailscale, a named Tailscale peer inside NetBird's range goes by a two-part rule, the
        /// tailnet's names and that range. It is carried by address, not by a website's rule.
        func tailnetOverlap(rule: String, host: String) -> Bool {
            guard !tailnetDomains.isEmpty else { return false }
            let names = tailnetDomains.count == 1 ? tailnetDomains[0] : "[" + tailnetDomains.joined(separator: " ") + "]"
            let prefix = "domain_suffix=\(names) && ip_cidr="
            guard rule.hasPrefix(prefix), IPv4Address(String(rule.dropFirst(prefix.count).prefix { $0 != "/" })) != nil else { return false }
            var name = host.lowercased()[...]
            while name.hasSuffix(".") { name = name.dropLast() }
            return tailnetDomains.contains { name == $0 || name.hasSuffix("." + $0) }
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
            return DnsRuleMatch(ending: entry.ending, kind: kind, via: entry.via)
        }

        func attribution(domain: String, destination: String, sites: Set<String>, own: Bool = false)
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
        /// Whether the engine's own rule that carried the connection matched by address (`ip_cidr`).
        var byAddress: Bool? = nil
        /// The probe inbound's username: a tunnel tag, or tag/route on a shared tunnel.
        var user: String? = nil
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
            /// Its full MagicDNS name without the final dot; empty when it has none.
            var dns = ""
            /// Its IPv6 address, empty when it has none: a saved exit may be either.
            var ip6 = ""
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
        /// Incoming connections, as the engine reports them: nil without the option, 1 shut or waiting, 2 open.
        var inbound: Int? = nil
        /// The saved choice of this user ("Let devices reach this Mac") and the node address it has learnt.
        var inboundOn: Bool? = nil
        var inboundAddress: String? = nil
        /// This user's saved choice of "Send and receive files".
        var filesOn: Bool? = nil
        /// Whether the tailnet lets this device send files (the admin console's "Send Files").
        var canShareFiles: Bool? = nil
        /// This user's saved choice of "Offer this Mac as an exit node".
        var exitNodeOn: Bool? = nil
        /// Whether the tailnet lets this Mac be used as an exit node (approved in Tailscale).
        var exitNodeApproved: Bool? = nil
        var networks: [LocalNetworks.State]? = nil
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
    /// `exit`, `dns` and `ip6` are absent from what an older extension sends: not in use, no full name and no second address, rather than
    /// no status at all.
    init(from decoder: Decoder) throws {
        enum Key: String, CodingKey { case name, ip, online, id, exit, dns, ip6 }
        let c = try decoder.container(keyedBy: Key.self)
        self.init(name: try c.decode(String.self, forKey: .name), ip: try c.decode(String.self, forKey: .ip), online: try c.decode(Bool.self, forKey: .online),
                  id: try c.decode(String.self, forKey: .id), exit: try c.decodeIfPresent(Bool.self, forKey: .exit) ?? false,
                  dns: try c.decodeIfPresent(String.self, forKey: .dns) ?? "",
                  ip6: try c.decodeIfPresent(String.self, forKey: .ip6) ?? "")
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
        var canReceiveFiles = false
        /// When its sign-in ends, in seconds since 1970; 0 when it doesn't.
        var keyExpiry: Int64 = 0
        /// Its sign-in ran out, which the online flag can outlast.
        var expired = false

        /// The first label of its MagicDNS name, which is the name the admin console gives it, so a renamed device is
        /// listed as renamed; without one, the name the device reports itself.
        var name: String {
            let label = (dns.split(separator: ".", omittingEmptySubsequences: false).first ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            return label.isEmpty ? host : label
        }
        /// The MagicDNS name without its final dot.
        var domain: String { String(dns.reversed().drop(while: { $0 == "." }).reversed()) }
        var device: Devices.Device? {
            guard !id.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return nil }
            return .init(id: id, name: name, os: os, dns: domain.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : domain,
                         ipv4: ips.first { !$0.contains(":") }, ipv6: ips.first { $0.contains(":") },
                         online: online && !expired, lastSeen: lastSeen, exitOption: exitOption && !expired, canReceiveFiles: canReceiveFiles,
                         expired: expired ? true : nil)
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
        var login: String? = nil

        var nodes: [Tailscale.Node] {
            groups.flatMap(\.peers).compactMap { peer -> Tailscale.Node? in
                guard peer.exitOption, !peer.expired, let ip = peer.ips.first else { return nil }
                return .init(name: peer.name, ip: ip, online: peer.online, id: peer.id, exit: peer.exit, dns: peer.domain,
                             ip6: peer.ips.first { $0.contains(":") } ?? "")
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
            return Devices(me: local, owners: owners, network: network.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : network,
                           login: login ?? groups.first { group in group.peers.contains { $0.id == local?.id } }?.login,
                           signInEnds: me.flatMap { $0.keyExpiry > 0 ? $0.keyExpiry : nil })
        }
    }

    struct Devices: Codable, Equatable, Sendable {
        struct Device: Codable, Equatable, Sendable {
            var id, name, os: String
            var dns, ipv4, ipv6: String?
            var online: Bool
            var lastSeen: Int64
            var exitOption: Bool
            /// Tailscale lists it as a device files can be sent to.
            var canReceiveFiles: Bool? = nil
            /// Its sign-in ran out; absent from what an older extension sends.
            var expired: Bool? = nil
        }
        struct Owner: Codable, Equatable, Sendable {
            var label: String?
            var devices: [Device]
        }
        var me: Device?
        var owners: [Owner]
        var network: String?
        var login: String? = nil
        /// When this Mac's sign-in ends, in seconds since 1970.
        var signInEnds: Int64? = nil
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
