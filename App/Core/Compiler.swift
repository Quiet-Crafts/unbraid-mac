import CryptoKit
import Darwin
import Foundation

/// Turns a Setup into a sing-box config.
///
/// Order of decisions for every connection: anything coming in through a tunnel is refused → DNS → unbraid itself →
/// blocked apps → home networks → LAN → the website's route → the app's route → default route. On macOS every app goes through the tunnel and is matched by the path of the process that
/// owns the connection: Direct apps leave through the engine's `direct` outbound, blocked apps are refused.
nonisolated enum Compiler {
    static let nordDns = "103.86.96.100"
    static let nordTP = "103.86.96.108"
    static let tsTag = "home-ts"
    /// Inbound tag of the app's own way into a chosen exit, for speed and health tests: a proxy on 127.0.0.1 whose
    /// user name is the exit's tunnel tag and whose password is random per engine start.
    static let probeTag = "probe"
    /// In-tunnel blocking resolvers, from each provider's docs: Mullvad ads+trackers+malware, PIA MACE, IVPN AntiTracker.
    static let filterDns = ["mullvad": "100.64.0.7", "pia": "10.0.0.244", "ivpn": "10.0.254.2"]
    static let lan = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32"]
    /// Local IPv6 that must never be refused with the rest of IPv6: unique-local, link-local, multicast.
    static let lan6 = ["fc00::/7", "fe80::/10", "ff00::/8"]
    static let tailnet = "100.64.0.0/10"

    struct Input: Sendable {
        var setup: Setup
        var links: [String: Link]
        /// Automatic port rotation per tunnel (`LinkPicker.serverKey`).
        var portStep: [String: Int] = [:]
        /// Routes without a usable tunnel. Their traffic is refused until a tunnel is available.
        var blocked: Set<String> = []
        /// Process path patterns per app key (bundle id or tool path); apps not installed have none, except where they
        /// were last seen (see `remembered`). Keys the setup doesn't route only count as apps here.
        var apps: [String: [String]]
        /// App keys whose patterns are only places they were last seen: not on this Mac now. Their rules stay (one
        /// installed there again is matched from its first connection), but they don't count as an app blocked or on
        /// an exit for what guards the whole Mac (ping, connections without an owner, HTTPS lookups): that would hold
        /// for good for an app that is gone, and the scan after its return restores it.
        var remembered: Set<String> = []
        /// unbraid's own bundle: its provider sign-ins and catalogue downloads never depend on a tunnel.
        var selfPattern: String
        /// The tailnet's MagicDNS domain, if known and accepted, while Tailscale runs (Store.tsSuffix): the engine's own
        /// tailnet rules follow it.
        var tsSuffix: String?
        /// The tailnet's domain the user accepted, whether Tailscale runs or not (`Sites.tailnet(of:)`): which websites
        /// are on the own network or in a Tailscale network is judged by it, the same in every input made from one setup.
        /// `.fromSetup` reads it from `setup`'s Home; the app gives every input the saved setup's (`.given`), so an
        /// older setup (a recovery's) or one without a Home of its own (a pause) is judged by the domain in force now.
        var siteDomain: SiteDomain = .fromSetup
        /// Loopback port and password of the app's own way into each exit; nil = none.
        var probe: (port: Int, password: String)?
        /// The domain websites are judged by (see `siteDomain`).
        var websiteDomain: String? { if case .given(let domain) = siteDomain { domain } else { Sites.tailnet(of: setup) } }
        /// What happens to connections whose program can't be found (see `Ownerless`).
        var ownerless: Ownerless = .refusedWhileSplit
        var tsLoginPending = false
        /// Proxy server passwords by keychain item (`Socks5Profile.item`). Nil: this caller runs no proxy server, and every
        /// proxy route is refused (`waitingProxies`).
        var socks5: [String: String]? = nil
        var fallback: FallbackRules? = nil
        /// A fallback may temporarily turn routed apps into blocks. Keep the original explicit choices
        /// separate so holding a route does not take away the whole Mac's local ping.
        var explicitBlocks: Set<String>? = nil
        /// A provisional reload must not spend consent or change the saved setup and its revision.
        var holdDirectPing = false
        /// The issuance captured with this setup, never supplied by a persisted running record.
        var pendingTailscaleKey: TsLogin.PendingKeyProof? = nil
        /// DNS rule scope supplied separately from the setup. Nil uses the setup's rules, even after dropping Home.
        var protectedDNSRules: [DnsRule]? = nil
        var protectedScope: [DnsRule] { protectedDNSRules ?? setup.prefs.dnsRules }
        /// Protection inputs refuse local names after dropping Home and can also hold the earlier tailnet report.
        var protectsTailnetDNS = false
        var tsDns: TsDns? {
            guard setup.home.tailscale || protectsTailnetDNS else { return nil }
            return Compiler.tailnetDNSCopy(setup.home, enabled: tailnetDNSEnabled && setup.prefs.tailnetDns)
        }
        fileprivate var heldDNSRules: [DnsRules.EffectiveRule] {
            return DnsRules.effective(manual: protectedScope, tailnet: tsDns,
                                      acceptedSuffix: Compiler.tsSuffix(tsSuffix) ?? websiteDomain)
        }
        var needsPauseTunnel: Bool { !setup.assignsNothing || !heldDNSRules.isEmpty }
        var tailnetDNSEnabled = ConfigVet.tailnetDNSEnabled
        var protonSourceSelectionEnabled = ProtonSetup.production
    }

    /// Process patterns and remote subnets from the saved setup, used only while compiling a stale fallback.
    struct FallbackRules: Sendable {
        var vpn: [String] = [], proxies: [String] = [], blocks: [String] = []
        var home: [String]
    }

    /// Where an input's website domain comes from (`Input.siteDomain`): its setup's Home, or a domain given whole, none
    /// included. Given, a cleared domain stays cleared even when the setup is an older one that still holds it.
    enum SiteDomain: Sendable, Equatable { case fromSetup, given(String?) }

    /// A connection whose program the engine can't find (it ended right after sending, the socket was the kernel's, or
    /// the lookup failed) matches no app rule, Block's included, and would take the default route. Refusing it is safer
    /// but can break traffic that has no owner for legitimate reasons, so the choice is one place:
    /// - followsDefault: as before, the default route (Direct, or the default VPN).
    /// - refusedWhileBlocking: refused while any app is blocked, so a blocked app can't get out that way.
    /// - refusedWhileSplit (default): also refused with Direct as the default and apps on a VPN, so a VPN app's last packets can't
    ///   leave from the Mac's own address; and with a VPN as the default while an app here leaves another way (Direct,
    ///   filtered Direct or another tunnel), so its packets can't take the default's tunnel. That refusal comes right
    ///   before the default's way out (its sign-in pages and lookups included): websites and app rules decide first.
    /// LAN, home, tailnet and unbraid's own traffic are decided before, and ping has its own rule.
    enum Ownerless: Sendable { case followsDefault, refusedWhileBlocking, refusedWhileSplit }

    /// Route id → the tunnel tag it runs on: routes that resolve to one server with one login share a tunnel.
    static func shared(_ s: Setup, _ links: [String: Link], blocked: Set<String> = [], tailnet: String? = nil) throws -> [String: String] {
        guard clashes(s, links.filter { !blocked.contains($0.key) }).isEmpty else { throw Refused(clashMessage) }
        var owners: [String: String] = [:]
        var out: [String: String] = [:]
        for r in s.activeRoutes(tailnet: tailnet) where r.tsExit == nil && !blocked.contains(r.id) {
            guard let link = links[r.id] else { throw Fail("No server for \(r.name)") }
            // Each route is checked before it can share: a plain tunnel owned by another route is never handed to it.
            try requireDisguise(r, link, s)
            let key = linkKey(r, link)
            if owners[key] == nil { owners[key] = "r-\(r.id)" }
            out[r.id] = owners[key]
        }
        return out
    }

    /// With Disguise on, never a plain tunnel: the picker holds such a route back, and this is the last stop. Run for
    /// every route before tunnels are shared (the hop is part of a tunnel's key, `wgKey`).
    private static func requireDisguise(_ r: Route, _ link: Link, _ s: Setup) throws {
        guard !r.imported, let mode = s.disguiseMode(r.loc.provider), case .wg(_, let peer, _, _) = link else { return }
        guard peer.hasInstalledDisguise(mode) else {
            throw Fail("Disguise is on, but \(r.name) has no \(mode.name) hop")
        }
    }

    /// The Shadowsocks hop a tunnel carries, if it has one: only a Mullvad route whose page is in Shadowsocks mode may, on
    /// a tunnel of its own (never one with a V2Ray hop, a Via or the provider's multi-hop). The picker strips a hop anywhere
    /// else; one that got past it is refused here, never compiled as a plain tunnel or with a different route's hop.
    private static func ssHop(_ r: Route, _ peer: WgPeer, _ s: Setup) throws -> SsHop? {
        guard let hop = peer.ss else { return nil }
        guard !r.imported, s.disguiseMode(r.loc.provider) == .shadowsocks, peer.vmess == nil, peer.hopEntry == nil, r.via == nil else {
            throw Fail("\(r.name): its Shadowsocks hop isn't set up")
        }
        return hop
    }

    static func compile(_ input: Input) throws -> String { try build(gated(input)).string }

    /// The exact same plan supplies the JSON and the aliases. A stage can compare the manifest's checked digest
    /// with the bytes returned by its own configuration check.
    static func compileWithInstalledManifest(_ input: Input) throws -> (config: String, manifest: InstalledManifest) {
        let plan = try Plan(gated(input))
        let config = try build(plan).string
        let checked = try ConfigVet.check(config, tailnetDNSEnabled: plan.i.tailnetDNSEnabled, hasTailnetDNSCopy: plan.i.tsDns != nil)
        let wire = try ConfigVet.installedWireEvidence(checked)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        var groups: [String: [String: InstalledManifest.Member]] = [:]
        for route in plan.active {
            guard let tag = plan.shared[route.id], case .wg(let relay, var peer, _, _)? = plan.i.links[route.id] else { continue }
            guard groups[tag]?[route.id] == nil else { throw Fail("Ambiguous installed route") }
            peer.ss = nil
            // The saved peer encoding excludes junk. The wire digest covers the hop separately, as it is emitted.
            let source = InstalledPeer(peer: peer, junk: peer.junk)
            let identity = [relay.name, relay.host, relay.ip, relay.publicKey]
            groups[tag, default: [:]][route.id] = .init(relay: .init(try encoder.encode(identity)),
                                                       peer: .init(try encoder.encode(source)))
        }
        return (config, InstalledManifest(groups: groups, blocked: plan.i.blocked, checkedDigest: .init(checked),
                                          wire: wire.transports, retryInvariant: wire.retryInvariant))
    }

    private struct InstalledPeer: Encodable {
        let peer: WgPeer
        let junk: Int
    }

    struct ManualDNSPreview {
        let section: J
    }

    /// The DNS section alone. Manual rules require matching connection rules before they can be used in a tunnel.
    static func manualDNSPreview(_ input: Input, rules: [DnsRule], tailnet: TsDns? = nil) throws -> ManualDNSPreview {
        let (p, tunnels, manual) = try prepareManualPreview(input, rules: rules, tailnet: tailnet)
        return ManualDNSPreview(section: dns(p, refusing: tunnels, manualRules: manual))
    }

    struct ManualConnectPreview {
        let dnsSection: J
        let routeSection: J
    }

    static func manualConnectPreview(_ input: Input, rules: [DnsRule], tailnet: TsDns? = nil) throws -> ManualConnectPreview {
        let (plan, tunnels, manual) = try prepareManualPreview(input, rules: rules, tailnet: tailnet)
        return ManualConnectPreview(
            dnsSection: dns(plan, refusing: tunnels, manualRules: manual),
            routeSection: route(plan, refusing: tunnels, manualRules: manual)
        )
    }

    enum ManualProtectionMode {
        case paused, denyAll, staleFallback, plainFallback
    }

    /// The restrictive sections only; no install or fallback consumer takes this preview.
    static func manualProtectionPreview(_ source: Input, rules: [DnsRule], mode: ManualProtectionMode,
                                        tailnet: TsDns? = nil) throws -> ManualConnectPreview {
        guard source.fallback == nil, DnsRules.validStored(rules) else { throw Fail("Invalid manual DNS preview input") }
        // Use the source setup since protection modes can drop its home tunnels.
        let tailnet = previewTailnet(tailnet, home: source.setup.home)
        var source = source
        source.protectedDNSRules = rules
        let input: Input
        let deny: Bool
        switch mode {
        case .paused:
            input = gated(pausedInput(source))
            deny = false
        case .denyAll:
            input = denyAllInput(source)
            deny = input.setup.defaultRoute == denied
        case .staleFallback:
            input = gated(staleFallbackInput(source.setup, selfPattern: source.selfPattern, apps: source.apps,
                                             protectedDNSRules: source.protectedDNSRules))
            deny = false
        case .plainFallback:
            guard DnsRules.effective(manual: rules, tailnet: tailnet, acceptedSuffix: tsSuffix(source.tsSuffix)).isEmpty else {
                throw Fail("A plain fallback cannot refuse manual DNS names")
            }
            var fallback = fallbackInput(prefs: source.setup.prefs, selfPattern: source.selfPattern)
            fallback.protectedDNSRules = rules
            input = gated(fallback)
            deny = false
        }
        let names = DnsRules.effective(manual: input.protectedScope, tailnet: tailnet, acceptedSuffix: tsSuffix(source.tsSuffix))
        let manual: ManualRules? = names.isEmpty ? nil : .restricted(names)
        let p = try Plan(input, deny: deny)
        let (endpoints, _) = try transports(p)
        let tunnels = tunnelTags(endpoints)
        return ManualConnectPreview(dnsSection: dns(p, refusing: tunnels, manualRules: manual),
                                    routeSection: route(p, refusing: tunnels, manualRules: manual))
    }

    private static func prepareManualPreview(_ input: Input, rules: [DnsRule], tailnet: TsDns?) throws -> (Plan, [String], ManualRules?) {
        guard input.fallback == nil, DnsRules.validStored(rules) else { throw Fail("Invalid manual DNS preview input") }
        let p = try Plan(gated(input))
        let (endpoints, outbounds) = try transports(p)
        let tunnels = tunnelTags(endpoints)
        let manual = placedLocalNames(p, rules: rules, tailnet: previewTailnet(tailnet, home: p.s.home),
                                      tunnels: tunnels, outbounds: outbounds)
        return (p, tunnels, manual)
    }

    private static func placedLocalNames(_ p: Plan, rules: [DnsRule], tailnet: TsDns?, tunnels: [String],
                                         outbounds: [J]) -> ManualRules? {
        guard !rules.isEmpty || tailnet != nil else { return nil }
        let defaultTunnel = defaultLocalNamesTunnel(p, tunnels: tunnels, outbounds: outbounds)
        let effective = DnsRules.effective(manual: rules, tailnet: tailnet, acceptedSuffix: tsSuffix(p.i.tsSuffix),
                                           hasDefaultTunnel: defaultTunnel != nil)
        return effective.isEmpty ? nil : .placed(ManualPolicy(effective, p, tunnels: tunnels, defaultTunnel: defaultTunnel))
    }

    static func hasDefaultLocalNamesTunnel(_ input: Input) -> Bool {
        guard let plan = try? Plan(gated(input)), let (endpoints, outbounds) = try? transports(plan) else { return false }
        return defaultLocalNamesTunnel(plan, tunnels: tunnelTags(endpoints), outbounds: outbounds) != nil
    }

    private static func defaultLocalNamesTunnel(_ p: Plan, tunnels: [String], outbounds: [J]) -> String? {
        let defaultTag = p.tag(p.s.defaultRoute)
        let isRelay = outbounds.contains { $0["tag"]?.str == defaultTag && $0["type"]?.str == "shadowsocks" && $0["network"] == nil }
        return p.active.contains { $0.id == p.s.defaultRoute } && (tunnels.contains(defaultTag) || isRelay) ? defaultTag : nil
    }

    private static func previewTailnet(_ report: TsDns?, home: Home) -> TsDns? {
        guard home.tailscale, let report, TsDns.sameServer(configured: home.tsControlUrl, reported: report.controlURL)
        else { return nil }
        return report
    }

    private static func tailnetDNSCopy(_ home: Home, enabled: Bool) -> TsDns? {
        guard enabled, let report = home.tsDns, TsDns.sameServer(configured: home.tsControlUrl, reported: report.controlURL)
        else { return nil }
        return report
    }

    /// Check only a grant that actually changes the compiled policy. A locked store must never
    /// prevent installing a protective configuration. Resolve nested apps and held routes as in build.
    struct PingPermission {
        let required: Bool

        init(_ input: Input) throws {
            guard input.setup.prefs.directPing, !input.holdDirectPing else { required = false; return }
            required = try Plan(gated(input)).usesDirectPing
        }

        func allows(_ current: Setup?) -> Bool {
            !required || current?.prefs.directPing == true
        }

        /// A superseding disconnect owns recovery. Losing consent in this same operation
        /// is an apply failure instead, even if the transport reported cancellation.
        func check(_ current: Setup?, ownsChange: Bool) throws {
            guard ownsChange else { throw CancellationError() }
            guard allows(current) else { throw Fail("Ping settings changed") }
        }
    }

    struct PendingTailscalePermission {
        let required: Bool
        let proof: TsLogin.PendingKeyProof?

        init(_ input: Input) {
            let home = input.setup.home
            guard home.tsAuthKey != nil, home.tsEnrolled == nil else {
                required = false
                proof = nil
                return
            }
            let i = gated(input)
            let active = i.setup.activeRoutes(tailnet: i.websiteDomain).filter { !i.blocked.contains($0.id) }
            required = Self.key(home, active: home.tailscale || Compiler.activeTailscaleExit(active) != nil) != nil
            proof = input.pendingTailscaleKey.flatMap { $0.matches(home) ? $0 : nil }
        }

        fileprivate static func key(_ home: Home, active: Bool) -> String? {
            active && home.tsEnrolled == nil ? home.tsAuthKey : nil
        }

        func allows(_ current: TsLogin.PendingKeyProof?) -> Bool {
            !required || (proof != nil && proof == current)
        }

        enum Decision: Equatable { case proceed, superseded, untouched, recover }
        static func decision(ownsChange: Bool, allows: Bool, disrupted: Bool) -> Decision {
            guard ownsChange else { return .superseded }
            if allows { return .proceed }
            return disrupted ? .recover : .untouched
        }
    }

    /// What this process knows may be sealed. A failed replacement can leave either issuance, so enable neither
    /// until a later seal is verified. A credential-free apply that does not persist cannot clear this restriction.
    enum PendingTailscaleSeal {
        case noKnownPending, pending(TsLogin.PendingKeyProof), uncertain

        mutating func submitted(_ permission: PendingTailscalePermission) {
            guard permission.required, let proof = permission.proof else { return }
            switch self {
            case .noKnownPending: self = .pending(proof)
            case .pending(let previous) where previous != proof: self = .uncertain
            case .pending, .uncertain: break
            }
        }

        mutating func confirmed(_ permission: PendingTailscalePermission) {
            if !permission.required { self = .noKnownPending }
            else if let proof = permission.proof { self = .pending(proof) }
            else { self = .uncertain }
        }

        func allows(_ current: TsLogin.PendingKeyProof?) -> Bool {
            switch self {
            case .noKnownPending: true
            case .pending(let proof): current == proof
            case .uncertain: false
            }
        }
    }

    private static func activeTailscaleExit(_ routes: [Route]) -> String? { routes.lazy.compactMap(\.tsExit).first }

    /// What the engine can actually use, after proxy overrides, website exclusions and route blocks.
    struct Routing: Sendable {
        let tags: [String: String]
        let probeDNS: [String: String]
        let tailscale: Bool
        let tsExit: String?
    }

    static func routing(_ input: Input) throws -> Routing {
        let plan = try Plan(gated(input))
        var tags = plan.shared
        for route in plan.active where route.tsExit != nil { tags[route.id] = tsTag }
        return Routing(tags: tags, probeDNS: plan.probeTags, tailscale: plan.tailscale, tsExit: plan.tsExit)
    }

    /// The resolver used by each health-checked exit.
    static func probeDNS(_ input: Input) throws -> [String: String] { try routing(input).probeDNS }

    /// What a start with no app open runs in place of [i]'s config when that one can't be sealed as it is: one waiting
    /// for a Tailscale sign-in, or one running a proxy server, whose password never leaves the app (its proxy routes are
    /// refused there). Nil: [i]'s own config is sealed.
    static func unattended(_ i: Input) -> Input? {
        guard i.tsLoginPending || (i.socks5 != nil && i.setup.routes.contains { $0.socks5 != nil }) else { return nil }
        var u = i
        u.tsLoginPending = false; u.socks5 = nil
        // Without proxy credentials a proxy program can move back onto its assigned route.
        // Never introduce a new exception just for an unattended start.
        if (try? PingPermission(i).required) != true { u.holdDirectPing = true }
        return u
    }

    /// [input] as it is built: port steps applied, proxy routes that can't run refused, and each running proxy's own
    /// program Direct, so its traffic never comes back into the proxy.
    static func gated(_ input: Input) -> Input {
        var i = input
        i.links = LinkPicker.ported(i.setup, i.links, step: i.portStep)
        i.blocked.formUnion(waitingProxies(i))
        for r in i.setup.activeRoutes where !i.blocked.contains(r.id) { if let app = r.socks5?.proxyApp { i.setup.apps[app] = DIRECT } }
        return i
    }

    /// The proxy routes that can't run now, refused like a route without a tunnel (never sent another way): all of them
    /// for a caller that gives no passwords, and one that isn't valid, waits for its password (`Route.keyless`), or has a
    /// login whose password isn't given.
    static func waitingProxies(_ i: Input) -> Set<String> {
        Set(i.setup.routes.filter { r in
            guard let x = r.socks5 else { return false }
            guard let passwords = i.socks5, x.valid, !r.keyless else { return true }
            // On this Mac as the default, its own program must be known and found: the default would carry its traffic.
            if r.id == i.setup.defaultRoute, x.onThisMac, x.proxyApp.flatMap({ i.apps[$0] })?.isEmpty != false { return true }
            return x.username != nil && passwords[x.item] == nil
        }.map(\.id))
    }

    /// The rule that sends a proxy's own address and port Direct: by address, or by name for one given by name.
    static func proxyGuard(_ x: Socks5Profile) -> J {
        let ip = FilterServer.ipv4(x.host) ? "\(x.host)/32" : x.host.contains(":") ? "\(x.host)/128" : nil
        return .o([ip == nil ? "domain" : "ip_cidr": .a([.s(ip ?? x.host)]), "port": .a([.i(x.port)]), "outbound": "direct"])
    }

    /// A proxy server as the engine dials it: SOCKS version 5, with its login when it has one.
    static func socks5Outbound(_ tag: String, _ x: Socks5Profile, password: String?) -> J {
        var o: [String: J] = ["type": "socks", "tag": .s(tag), "server": .s(x.host), "server_port": .i(x.port), "version": "5"]
        if let u = x.username { o["username"] = .s(u); o["password"] = .s(password ?? "") }
        return .o(o)
    }

    /// What a change that failed twice leaves running (`Connection.recover`): every app that would go through a VPN
    /// route is blocked, as Block blocks (connections and lookups refused, the local network only as Settings allow
    /// blocked apps), and so is everything else unless Direct is the default: connections refused before anything is
    /// looked up for them, lookups that no Direct app asked for refused. Direct apps and unbraid itself go direct (a
    /// Direct app inside the bundle of an app on a VPN is blocked with it). No tunnel and no credentials, so nothing a
    /// provider or the tailnet could fail on. Built again from its own output, it comes out the same.
    static func denyAll(_ i: Input) throws -> String {
        let blocking = denyAllInput(i)
        return try build(blocking, deny: blocking.setup.defaultRoute == denied).string
    }

    /// What `denyAll` builds from [i]: no route, no link, no probe, nothing of the home tunnels; each app Direct or blocked.
    static func denyAllInput(_ i: Input) -> Input {
        let s = i.setup
        var prefs = s.prefs
        prefs.directPing = false
        // As for a pause: without the home tunnels a remote home's subnets can't be told from this network.
        if s.home.wg != nil || (s.home.tailscale && !s.home.subnets.isEmpty), prefs.killLevel == .internet { prefs.killSwitchHome = true }
        // With a VPN as the default, the default route is one no route answers to: Direct apps then get rules of their
        // own, ahead of the refusal of everything else.
        let deny = s.defaultRoute != DIRECT
        var blocking = i
        var apps = s.apps.mapValues { $0 == DIRECT ? DIRECT : BLOCK }
        // An app on a VPN default inside a Direct app's bundle (`nestedDefaults`) is blocked with the other VPN apps.
        if deny { for key in nestedDefaults(s, i.apps) { apps[key] = BLOCK } }
        // A website on a VPN route is refused like an app on one: left out, it would follow its app out, a Direct one's
        // from the Mac's own address.
        // Only websites whose rules apply: one on the own network or in a Tailscale network stays without a rule here too.
        let sites = Sites.applied(s, tailnet: i.websiteDomain).mapValues { $0 == DIRECT ? DIRECT : BLOCK }
        blocking.explicitBlocks = i.explicitBlocks ?? Set(s.apps.compactMap { $0.value == BLOCK ? $0.key : nil })
        blocking.siteDomain = .given(i.websiteDomain)
        blocking.setup = Setup(routes: [], defaultRoute: deny ? denied : DIRECT, apps: apps, sites: sites, favorites: [],
                               home: dnsProtectionHome(s.home, copy: i.tsDns), prefs: prefs)
        blocking.protectsTailnetDNS = true
        blocking.links = [:]
        blocking.blocked = []
        blocking.probe = nil
        return blocking
    }

    static func pausedInput(_ source: Input) -> Input {
        var paused = source
        paused.setup = pausedSetup(source.setup, tailnetDNSEnabled: source.tailnetDNSEnabled)
        paused.protectsTailnetDNS = true
        paused.siteDomain = .given(source.websiteDomain)
        paused.links = [:]
        paused.blocked = []
        paused.probe = nil
        paused.socks5 = nil
        return paused
    }

    static func pausedSetup(_ s: Setup, tailnetDNSEnabled: Bool = ConfigVet.tailnetDNSEnabled) -> Setup {
        var prefs = s.prefs
        prefs.directPing = false
        // The pause drops the home tunnels, so the engine can't tell a remote home's subnets from this network: blocked apps
        // get no LAN allowance meanwhile (the profile is the same at both levels, so this needs no restart).
        if s.home.wg != nil || (s.home.tailscale && !s.home.subnets.isEmpty), prefs.killLevel == .internet { prefs.killSwitchHome = true }
        // What is blocked stays blocked through a pause: apps, and websites (refused for every app that asks macOS).
        let copy = tailnetDNSCopy(s.home, enabled: tailnetDNSEnabled && prefs.tailnetDns && s.home.tailscale)
        return Setup(routes: [], defaultRoute: DIRECT, apps: s.apps.filter { $0.value == BLOCK }, sites: s.sites.filter { $0.value == BLOCK },
                     favorites: [], home: dnsProtectionHome(s.home, copy: copy), prefs: prefs)
    }

    /// Keep only the DNS copy and the identity needed to interpret it when the protection setup drops its home tunnels.
    private static func dnsProtectionHome(_ home: Home, copy: TsDns?) -> Home {
        guard let copy else { return Home() }
        return Home(tsControlUrl: home.tsControlUrl, tsSuffix: home.tsSuffix,
                    tsSuffixConfirmed: home.tsSuffixConfirmed, tsDns: copy)
    }

    /// What the extension seals in place of a copy a sign-out or erase removed while Connect on Demand couldn't be turned
    /// off (`Connection.sealFallbackIfStuck`): no route, app, home or tailnet. Manual local names are refused and other
    /// traffic goes Direct, with the user's kill-switch and local-network preferences. No account or remote resolver.
    static func fallback(prefs: Prefs, selfPattern: String) throws -> String {
        return try compile(fallbackInput(prefs: prefs, selfPattern: selfPattern))
    }

    private static func fallbackInput(prefs: Prefs, selfPattern: String) -> Input {
        var prefs = prefs
        prefs.filter = Filter(); prefs.customDns = []
        prefs.directPing = false
        let setup = Setup(routes: [], defaultRoute: DIRECT, apps: [:], favorites: [], home: Home(), prefs: prefs, servers: [])
        // Use the same DNS and TUN refusals as the stale fallback. With no Home there is no tailnet report.
        return Input(setup: setup, links: [:], apps: [:], selfPattern: selfPattern, tsSuffix: nil, probe: nil,
                     protectsTailnetDNS: !prefs.dnsRules.isEmpty)
    }

    /// The keys whose patterns `staleFallback` needs for [setup]: every app installed here ([installed], the catalogue's
    /// list), every key the setup names, and each route's proxy program, which goes Direct. unbraid's own bundle ([own]) is
    /// never one of them, even where the setup routes it: at an unattended start it goes Direct, so what the user opens
    /// can still reach what it needs.
    static func fallbackKeys(_ setup: Setup, installed: [String], own: String?) -> [String] {
        var keys = Set(installed).union(setup.apps.keys).union(setup.routes.compactMap { $0.socks5?.proxyApp })
        if let own { keys.remove(own) }
        return Array(keys)
    }

    /// What an unattended start runs in place of a sealed copy older than the setup (`SetupStamp`): no route, no home, no
    /// tailnet, no server and no account, everything direct, but every app and website whose route isn't Direct is held
    /// offline as a Block is, with the user's kill-switch and local-network preferences. Checked by
    /// `ConfigVet.isFallback(_:blocks:)`.
    /// Held: an app on a VPN or proxy route of its own (a proxy can't run without its password, which only the open app
    /// gives), and, with a VPN or proxy default, every app that only follows it. [apps] is therefore every installed app's
    /// patterns, not only the routed ones (`AppCatalog.fallbackKeys`, which the note is published again from): nothing goes out from
    /// the Mac's own address while the user asked for a VPN. An app set to Direct, unbraid itself and the system resolver
    /// go out as they did, and the fallback still refuses nothing wholesale: with Direct as the default only the apps on a
    /// route of their own are held.
    /// A hold is not a Block the user set: it keeps the local network where a Block has only what the kill switch's level
    /// gives it. A proxy that can't run refuses local traffic too.
    static func staleFallback(_ setup: Setup, selfPattern: String, apps: [String: [String]],
                              tailnetDNSEnabled: Bool = ConfigVet.tailnetDNSEnabled) throws -> String {
        let input = staleFallbackInput(setup, selfPattern: selfPattern, apps: apps, tailnetDNSEnabled: tailnetDNSEnabled)
        let json = try compile(input)
        // A permanent rejection must take the empty-fallback path in SetupNote.publish, so the new stamp still arrives.
        let hasCopy = input.tsDns != nil
        let checked = try ConfigVet.check(json, tailnetDNSEnabled: tailnetDNSEnabled, hasTailnetDNSCopy: hasCopy)
        guard ConfigVet.isFallback(checked, blocks: true, allowsTailnetDNS: tailnetDNSEnabled && hasCopy) else {
            throw Fail("The stale fallback was refused")
        }
        return json
    }

    static func staleFallbackInput(_ setup: Setup, selfPattern: String, apps: [String: [String]],
                                   protectedDNSRules: [DnsRule]? = nil,
                                   tailnetDNSEnabled: Bool = ConfigVet.tailnetDNSEnabled) -> Input {
        var prefs = setup.prefs
        prefs.filter = Filter(); prefs.customDns = []
        prefs.directPing = false
        let copy = tailnetDNSCopy(setup.home, enabled: tailnetDNSEnabled && prefs.tailnetDns && setup.home.tailscale)
        let protectionHome = dnsProtectionHome(setup.home, copy: copy)
        var s = Setup(routes: [], defaultRoute: DIRECT, apps: [:], favorites: [], home: protectionHome, prefs: prefs, servers: [])
        let proxies = Set(setup.routes.filter { $0.socks5 != nil }.map(\.id))
        let home = (setup.home.tailscale ? homeSubnets(setup) : []) + (setup.home.wg.map(homeCidrs) ?? [])
        var fallback = FallbackRules(home: home)
        for key in apps.keys.sorted() {
            let id = setup.apps[key] ?? setup.defaultRoute
            guard id != DIRECT else { continue }
            s.apps[key] = BLOCK
            let patterns = apps[key] ?? []
            if proxies.contains(id) { fallback.proxies += patterns }
            else if id == BLOCK { fallback.blocks += patterns }
            else { fallback.vpn += patterns }
        }
        // Only the websites whose rules apply (`Sites.applied`): one normal compilation ignores (a name on the own network
        // or in a Tailscale network) is no website rule at all there, and must not become a Block here.
        let sites = Sites.applied(setup)
        let held = sites.filter { $0.value != DIRECT }
        s.sites = held.mapValues { _ in BLOCK }
        for (name, id) in sites where id == DIRECT && held.keys.contains(where: { Sites.under(name, $0) }) {
            s.sites[name] = DIRECT
        }
        return Input(setup: s, links: [:], apps: apps.filter { s.apps[$0.key] != nil }, selfPattern: selfPattern, tsSuffix: nil, probe: nil,
                     fallback: fallback, explicitBlocks: Set(setup.apps.compactMap { $0.value == BLOCK ? $0.key : nil }),
                     protectedDNSRules: protectedDNSRules, protectsTailnetDNS: true, tailnetDNSEnabled: tailnetDNSEnabled)
    }

    /// The system resolver: its lookups are everyone's, so a deny-all never refuses it as an app (see `othersRefused`).
    static let systemResolver = "^/usr/sbin/mDNSResponder$"

    /// The default route of a deny-all configuration that doesn't let everything else out directly.
    static let denied = "denied"
    private static let filteredDirect = "__filtered_direct"
    /// Names the compiler gives a meaning of their own: no route may be called one (a saved or restored setup that has
    /// one would have it read as Direct, Block or a refusal, whatever the route says it is).
    static let reservedIds: Set = [DIRECT, BLOCK, denied, filteredDirect]

    /// The tailnet's search domain the tunnel's resolver gets with [i] (short names expand to it, as with the Tailscale
    /// app): its MagicDNS domain while the setup has a Tailscale home and the extension takes the name, otherwise none ("").
    /// [tailnet]: whether the user's setup has one, when [i] runs without its home (a pause, a deny-all): the domain stays,
    /// so a short tailnet name still expands to it and is refused (see `dns`) rather than asked of the local network.
    static func searchDomain(_ i: Input, tailnet: Bool? = nil) -> String {
        guard tailnet ?? i.setup.home.tailscale, let d = tsSuffix(i.tsSuffix), Staging.isSearchDomain(d) else { return "" }
        return d
    }

    private static func tunnelTags(_ endpoints: [J]) -> [String] {
        Array(Set(endpoints.compactMap { $0["tag"]?.str })).sorted()
    }

    /// [deny]: what no app rule claims is refused (see `denyAll`).
    private static func build(_ i: Input, deny: Bool = false) throws -> J {
        try build(Plan(i, deny: deny))
    }

    private static func build(_ p: Plan) throws -> J {
        guard DnsRules.validStored(p.i.protectedScope) else { throw Fail("Invalid local DNS rules") }
        let (endpoints, outbounds) = try transports(p)
        let tunnels = tunnelTags(endpoints)
        let manual: ManualRules?
        if p.i.protectsTailnetDNS {
            let effective = p.i.heldDNSRules
            manual = effective.isEmpty ? nil : .restricted(effective)
        } else {
            manual = placedLocalNames(p, rules: p.i.protectedScope, tailnet: p.i.tsDns, tunnels: tunnels, outbounds: outbounds)
        }
        let config: J = [
            "log": ["level": "warn", "timestamp": false],
            "dns": dns(p, refusing: tunnels, manualRules: manual),
            "inbounds": .a(inbounds(p)),
            "endpoints": .a(endpoints),
            "outbounds": .a(outbounds),
            "route": route(p, refusing: tunnels, manualRules: manual, productionDNS: true),
            "experimental": ["cache_file": ["enabled": true, "path": "cache.db", "store_fakeip": true]],
        ]
        return config
    }

    private static func route(_ p: Plan, refusing tunnels: [String], manualRules: ManualRules? = nil,
                              productionDNS: Bool = false) -> J {
        ["rules": .a(routingRules(p, refusing: tunnels, manualRules: manualRules, productionDNS: productionDNS)),
         "final": .s(p.active.isEmpty || p.i.blocked.contains(p.s.defaultRoute) ? "direct" : p.tag(p.s.defaultRoute)),
         "auto_detect_interface": true, "default_domain_resolver": "local"]
    }

    /// What every part of the config reads, decided once: the routes in use, the tunnel each runs on, the apps matched
    /// to them and the home ranges.
    private struct Plan {
        let s: Setup
        let i: Input
        let active: [Route]
        /// Route id → its tunnel tag (see `shared`).
        let shared: [String: String]
        /// Apps with their own route (or the default one, inside a bundle with another), grouped by route, matched by the
        /// paths of their processes. Apps not installed match nothing and are left out, unless remembered where they were.
        let perApp: [(id: String, match: J)]
        /// Websites with a route of their own, most specific first, as runs that share a route: what each matches (the
        /// names and every name under them). Matched on the name the engine itself answered a lookup for (a fake-IP
        /// connection reaches the rules as that name), never on one read off the connection: an app could write any
        /// name there and take a website's route, Direct included, to an address of its choosing. So an app that looks
        /// names up itself keeps its own route.
        let sites: [(id: String, match: [String: J])]
        /// Explicit blocks hold even local ping. Missing routes hold only internet ping.
        let blocksPing: Bool
        var usesDirectPing: Bool {
            !blocksPing && !blocking && s.defaultRoute == DIRECT && appsOnExits && s.prefs.directPing && !i.holdDirectPing
        }
        /// Whether an app installed here is blocked, and whether one is on an exit of its own (see `Input.remembered`).
        let blocking: Bool
        let appsOnExits: Bool
        /// An app here leaves by another way than the default route: Direct, filtered Direct or another tunnel (a route
        /// sharing the default's tunnel leaves the same way). Blocked apps are `blocking`'s.
        let appsOffDefault: Bool
        /// Ranges reached through a home tunnel: the tailnet's advertised subnets and the home WireGuard's.
        let home: [String]
        /// Every tunnel the app can test → the DNS of a route on it.
        let probeTags: [String: String]
        /// Where lookups no rule claims go (mDNSResponder's for every app, and `final` for the engine's own, though its
        /// servers' names are resolved on `local` by `default_domain_resolver`): the default VPN's resolver, or the local
        /// one with Direct as the default or no route in use.
        let defaultDns: String
        /// What no app rule claims is refused, connections and lookups (`denyAll`).
        let deny: Bool
        /// The Tailscale exit node in use, judged as the rules judge which routes run (by the input's tailnet domain, not
        /// the setup's own `tsExit`): a website alone on an exit route then always gets the Tailscale it is sent to.
        let tsExit: String?
        /// Tailscale runs for home access or for an exit route in use.
        var tailscale: Bool { s.home.tailscale || tsExit != nil }

        init(_ i: Input, deny: Bool = false) throws {
            let s = i.setup, running = s.activeRoutes(tailnet: i.websiteDomain), active = running.filter { !i.blocked.contains($0.id) }
            self.s = s; self.i = i; self.active = active; self.deny = deny
            tsExit = Compiler.activeTailscaleExit(active)
            // Block is an app's choice, not a default: everything else would go Direct, or to tunnels that don't exist.
            guard s.defaultRoute != BLOCK else { throw Fail("Block can't be the default route. Make Direct or a VPN route the default.") }
            guard !s.routes.contains(where: { Compiler.reservedIds.contains($0.id) }) else { throw Fail("A route has a name unbraid keeps for itself. Remove that route, then connect again.") }
            // A default that names no route (a damaged or older saved setup) would send everything Direct when nothing else
            // is in use, and name a tunnel that doesn't exist otherwise: refused either way, never silently Direct.
            guard deny || s.defaultRoute == DIRECT || s.route(s.defaultRoute) != nil else {
                throw Fail("The default route is no longer one of your routes. Choose a default route in unbraid, then connect again.")
            }
            guard Set(active.compactMap(\.tsExit)).count <= 1 else {
                throw Fail("Tailscale allows one exit node at a time. Use the same node for every Tailscale route.")
            }
            // Tailscale-exit routes ride the Tailscale endpoint, whose exit node is set there. Routes that resolve to the
            // same server with the same credentials share one tunnel: two with one key would fight over it.
            if i.protonSourceSelectionEnabled {
                for route in active where !route.imported {
                    guard let proton = Providers.get(route.loc.provider) as? any ProtonPlan else { continue }
                    guard let link = i.links[route.id], proton.vouches(link, at: route.loc) else {
                        throw Fail("\(route.name): Proton can't verify its server source. Use Change Location… to pick it again.")
                    }
                }
            }
            shared = try Compiler.shared(s, i.links, blocked: i.blocked, tailnet: i.websiteDomain)
            var byRoute: [(id: String, patterns: [String])] = []
            // An app with no entry follows the default route (one the user chose for it is an entry, even when it is the
            // default); a follower nested in a bundle routed elsewhere is grouped with the default route here (`nestedDefaults`).
            let routeOf = { (key: String) in s.apps[key] ?? s.defaultRoute }
            for (id, keys) in Dictionary(grouping: Array(s.apps.keys) + Compiler.nestedDefaults(s, i.apps), by: { routeOf($0) == DIRECT && s.prefs.effectiveFilter.through($0) ? Compiler.filteredDirect : routeOf($0) }).sorted(by: { $0.key < $1.key })
            where id == DIRECT || id == Compiler.filteredDirect || id == BLOCK || running.contains(where: { $0.id == id }) {
                let patterns = keys.sorted().flatMap { i.apps[$0] ?? [] }
                if !patterns.isEmpty { byRoute.append((id, patterns)) }
            }
            // An app inside another's bundle (Simulator inside Xcode, a helper tool) matches the outer bundle's pattern
            // too, and the first rule wins: patterns go first by how many app bundles contain them, so the innermost
            // assignment decides whatever the routes are called. Without nesting this is one group per route, by id.
            // An app on the default route needs no rule of its own, unless it sits inside a bundle with another route: then
            // its rule keeps it (connections and lookups) on the default route.
            let all = Set(byRoute.flatMap(\.patterns)), assigned = byRoute.filter { $0.id != s.defaultRoute }.flatMap(\.patterns)
            var tiers: [(depth: Int, order: Int, id: String, patterns: [String])] = []
            for (order, g) in byRoute.enumerated() {
                let own = g.id != s.defaultRoute || (g.id == DIRECT && s.prefs.effectiveFilter.server != nil && s.prefs.effectiveFilter.direct) ? g.patterns : g.patterns.filter { p in assigned.contains { Compiler.contains($0, p) } }
                let byDepth = Dictionary(grouping: own) { p in all.filter { Compiler.contains($0, p) }.count }
                tiers += byDepth.map { (depth: $0.key, order: order, id: g.id, patterns: $0.value) }
            }
            perApp = tiers.sorted { ($1.depth, $0.order) < ($0.depth, $1.order) }.map { (id: $0.id, match: J.strings($0.patterns)) }
            // Only patterns of apps here count; a pattern an app here shares with one remembered is that app's. A blocked
            // bundle remembered still refuses an app here inside it, so that one counts as blocked, routed or not (a pause
            // routes blocks only, but passes every app's patterns).
            let live = Set(i.apps.filter { !i.remembered.contains($0.key) }.values.joined())
            let liveRoutes = Set(tiers.filter { !live.isDisjoint(with: $0.patterns) }.map(\.id))
            // ICMP has no reliable owner. An explicit Block includes a nested app caught by a remembered
            // parent, but a missing app alone must not hold ping for the entire Mac.
            let explicit = i.explicitBlocks ?? Set(s.apps.compactMap { $0.value == BLOCK ? $0.key : nil })
            blocksPing = !explicit.isSubset(of: i.remembered) || explicit.contains { key in
                (i.apps[key] ?? []).contains { b in live.contains { b == $0 || Compiler.contains(b, $0) } }
            }
            let blockedPatterns = tiers.filter { $0.id == BLOCK || i.blocked.contains($0.id) }.flatMap(\.patterns)
            blocking = liveRoutes.contains(BLOCK) || !liveRoutes.isDisjoint(with: i.blocked) || blockedPatterns.contains { b in live.contains { Compiler.contains(b, $0) } }
            appsOnExits = liveRoutes.contains { $0 != DIRECT && $0 != Compiler.filteredDirect && $0 != BLOCK }
            let tunnels = shared, defaultTag = Self.tag(s.defaultRoute, s, tunnels)
            appsOffDefault = liveRoutes.contains { $0 != BLOCK && Self.tag($0, s, tunnels) != defaultTag }
            home = (s.home.tailscale ? homeSubnets(s) : []) + (s.home.wg.map(homeCidrs) ?? [])
            defaultDns = s.defaultRoute == DIRECT && s.prefs.effectiveFilter.server != nil && s.prefs.effectiveFilter.direct && !deny ? "dns-filter" : s.defaultRoute == DIRECT || active.isEmpty || i.blocked.contains(s.defaultRoute) ? "local" : Self.dns(s.defaultRoute, s, shared, i.links)
            // The websites whose rules apply (`Sites.applied`): a block always, a route or Direct unless its name is on the
            // own network or in a Tailscale network, judged by the domain the user accepted, the same in every input.
            // Where the private names under a website go is the order's to decide (see `dns`).
            sites = Sites.runs(Sites.applied(s, tailnet: i.websiteDomain)).map { run in
                (id: run.id, match: ["domain": J.strings(run.names), "domain_suffix": J.strings(run.names.map { "." + $0 })])
            }
            // Tailscale even without an exit route (its nodes). Health checks distinguish failed exits from an offline Mac,
            // including when STUN is blocked, so Direct joins any other.
            var probeTags: [String: String] = [:]
            for r in active where probeTags[Self.tag(r.id, s, shared)] == nil { probeTags[Self.tag(r.id, s, shared)] = Self.dns(r.id, s, shared, i.links) }
            if s.home.tailscale || tsExit != nil, probeTags[tsTag] == nil { probeTags[tsTag] = defaultDns }
            if !probeTags.isEmpty { probeTags["direct"] = "local" }
            self.probeTags = probeTags
        }

        private static func tag(_ id: String, _ s: Setup, _ shared: [String: String]) -> String {
            (id == DIRECT || id == Compiler.filteredDirect) ? "direct" : s.route(id)?.tsExit != nil ? tsTag : shared[id] ?? "r-\(id)"
        }

        func tag(_ id: String) -> String { Self.tag(id, s, shared) }
        private static func dns(_ id: String, _ s: Setup, _ shared: [String: String], _ links: [String: Link]) -> String {
            if id == Compiler.filteredDirect { return "dns-filter" }
            if id == DIRECT { return "local" }
            if s.prefs.effectiveFilter.coversRoutes { return "dns-\(tag(id, s, shared))" }
            if let r = s.route(id), case .ovpn = links[id], !s.prefs.effectiveFilter.coversRoutes && (r.imported || r.loc.provider != "nord") {
                return "dns-ovpn-\(tag(id, s, shared))"
            }
            return "dns-r-\(id)"
        }
        func dns(_ id: String) -> String { Self.dns(id, s, shared, i.links) }
        func onTs(_ id: String) -> Bool { s.route(id)?.tsExit != nil }
        func proxied(_ id: String) -> Bool { s.route(id)?.socks5 != nil }
        func v4Only(_ id: String) -> Bool {
            // WireGuard exits are compiled with IPv4-only AllowedIPs. OpenVPN can learn an IPv6 tunnel address
            // from its server at runtime, and a Shadowsocks relay can carry IPv6 destinations.
            guard shared[id] != nil, case .wg = i.links[id] else { return false }
            return true
        }
        var homeTs: Bool { s.home.tailscale }
        var proxyApps: [String] { active.compactMap(\.socks5?.proxyApp).flatMap { i.apps[$0] ?? [] } }
        var heldProxyMatches: [J] {
            perApp.compactMap { id, match in i.blocked.contains(id) && s.route(id)?.socks5 != nil ? match : nil }
        }
        var manualProxyMatches: [J] {
            let helpers = proxyApps
            return heldProxyMatches + (helpers.isEmpty ? [] : [J.strings(helpers)])
        }
        /// A website's traffic is refused: Block, a route without a tunnel right now, or one the setup no longer has
        /// (never sent to its app's route or the default instead).
        func refused(site id: String) -> Bool { id == BLOCK || i.blocked.contains(id) || (id != DIRECT && s.route(id) == nil) }
        /// Where a website's names are looked up: at its route's exit; a Direct one with the filter where the filter
        /// covers Direct traffic.
        func siteDns(_ id: String) -> String {
            id == DIRECT && sitesFiltered ? "dns-filter" : dns(id)
        }
        /// A Direct website's lookups use the filter: one is set, and it covers Direct traffic or Direct apps.
        var sitesFiltered: Bool {
            let f = s.prefs.effectiveFilter
            return f.server != nil && (f.direct || f.directApps) && sites.contains { $0.id == DIRECT }
        }
        /// OpenVPN routes use the DNS their server pushes, except NordVPN's own: those keep Nord's resolvers.
        func pushedDns(_ r: Route) -> Bool { !s.prefs.effectiveFilter.coversRoutes && (r.imported || r.loc.provider != "nord") }
        /// The match of the blocked apps, installed here or remembered where they were; a block with nothing to match
        /// changes nothing. `blocking`: one is installed here. `appsOnExits`: apps here kept on an exit of their own, whose
        /// lookups and pings must not leave by the default route.
        var blocked: [J] { perApp.filter { $0.id == BLOCK }.map(\.match) }
        /// In a deny-all whose blocked apps don't keep the local network, what has a program that is neither unbraid, a
        /// Direct app nor the system resolver (an app following the VPN default) is refused as a blocked app is, where a
        /// blocked app is: before DNS (its own lookups never reach a resolver) and the local network. Traffic without a
        /// program keeps the exceptions documented for it. Nil otherwise.
        var othersRefused: J? {
            guard deny, !s.prefs.blockedAppsReachLAN else { return nil }
            let own = [J.s(i.selfPattern), .s(Compiler.systemResolver)] + perApp.filter { $0.id == DIRECT || $0.id == Compiler.filteredDirect }.flatMap { $0.match.list ?? [] }
            return ["type": "logical", "mode": "and", "action": "reject",
                    "rules": [["process_path_regex": ["."]], ["process_path_regex": .a(own), "invert": true]]]
        }
    }

    /// Order of decisions: what comes in through a tunnel → blocked apps → DNS → the app's own tests → unbraid itself →
    /// home networks and LAN → each app's route → the default route.
    private static func routingRules(_ p: Plan, refusing tunnels: [String], manualRules: ManualRules? = nil,
                                     productionDNS: Bool = false) -> [J] {
        let s = p.s
        // Destination rules that beat any app rule, repeated after every resolve: fake-IP connections only get a real
        // address there.
        let unspecified: J = ["ip_cidr": ["0.0.0.0/32", "::/128"], "action": "reject", "no_drop": true]
        var network: [J] = [unspecified]
        if let w = s.home.wg, !homeCidrs(w).isEmpty { network.append(["ip_cidr": J.strings(homeCidrs(w)), "outbound": "home-wg"]) }
        if p.homeTs { network.append(["ip_cidr": J.strings([tailnet] + homeSubnets(s)), "outbound": .s(tsTag)]) }
        if s.prefs.lan { network.append(["ip_cidr": J.strings(lan + lan6), "outbound": "direct"]) }

        // Tailscale's control plane and login pages never ride the tailnet for apps on a Tailscale exit: a not yet
        // signed-in exit node would otherwise block its own sign-in.
        var tsLogin: [(String, J)] = []
        if p.tailscale && p.i.tsLoginPending {
            if p.tsExit != nil && officialTs(s.home) { tsLogin.append(("domain_suffix", ["tailscale.com", "tailscale.io"])) }
            if let h = s.home.tsControlUrl.flatMap({ URL(string: $0)?.host?.trimmingCharacters(in: CharacterSet(charactersIn: "[]")) }) {
                // An address is matched as one; any other host by name, one starting with a digit ("1-control.example.com") too.
                if !h.contains(":") || !h.contains("%") {
                    tsLogin.append(ipv4(h) != nil ? ("ip_cidr", .a([.s("\(h)/32")])) : h.contains(":") ? ("ip_cidr", .a([.s("\(h)/128")])) : ("domain", .a([.s(h)])))
                }
            }
        }

        // Blocked apps first: no LAN, no home, no connections. Their DNS queries reach the engine through the system
        // resolver (mDNSResponder), which has no app to match; those get fake addresses that lead nowhere. At the kill
        // switch's Internet level they keep the home network, as that level says (it enters the tunnel at both levels).
        // Never DNS, though: a resolver on the home network (the router's) would answer, a channel to the internet.
        var rules: [J] = []
        // A tunnel's far side (the provider's server, the home server, a tailnet peer) can open connections into it. The
        // engine takes those to the tunnel's own address as the Mac's localhost and routes any other like the Mac's own
        // traffic: into the home network, or out through Direct from the user's address. unbraid only connects out, so
        // nothing that arrives through a tunnel goes anywhere. Replies to the Mac's own connections don't come here, except
        // fragmented ones and those arriving after the engine forgot their flow: it can't map them back to the app, so
        // they are refused here, lost either way.
        if !tunnels.isEmpty { rules.append(["inbound": J.strings(tunnels), "action": "reject"]) }
        rules.append(["ip_cidr": J.strings(Array(ConfigVet.fakeRanges.dropFirst())), "action": "reject", "no_drop": true])
        // Block comes before LAN, Home and website exceptions. The other inbounds are refused above
        // or carry only the app's TCP/UDP probes. Keep the plain rejection accepted by the fallback.
        if p.blocksPing { rules.append(["network": "icmp", "action": "reject"]) }
        // A held VPN app keeps the printer. Proxy apps never do, and a remote Home subnet must win over
        // either LAN allowance, including the one a Block receives at the Internet kill-switch level.
        if let f = p.i.fallback, s.prefs.lan, s.prefs.killSwitch {
            if !f.proxies.isEmpty { rules.append(["process_path_regex": J.strings(f.proxies), "action": "reject"]) }
            if !f.home.isEmpty {
                rules += p.blocked.map { ["process_path_regex": $0, "ip_cidr": J.strings(f.home), "action": "reject"] }
            }
            if !f.vpn.isEmpty {
                if !s.prefs.blockedAppsReachLAN, !f.blocks.isEmpty {
                    rules.append(["process_path_regex": J.strings(f.blocks), "action": "reject"])
                }
                rules.append(["process_path_regex": J.strings(f.vpn), "port": [53, 853], "action": "reject"])
                rules.append(["process_path_regex": J.strings(f.vpn), "ip_cidr": J.strings(lan + lan6), "outbound": "direct"])
            }
        }
        if s.prefs.blockedAppsReachLAN {
            rules += p.blocked.map { ["process_path_regex": $0, "port": [53, 853], "action": "reject"] }
            // A remote home's subnets (through Tailscale or a home tunnel) aren't this network: refused, never sent direct.
            if !p.home.isEmpty { rules += p.blocked.map { ["process_path_regex": $0, "ip_cidr": J.strings(p.home), "action": "reject"] } }
            rules += p.blocked.map { ["process_path_regex": $0, "ip_cidr": J.strings(lan + lan6), "outbound": "direct"] }
        }
        rules += p.blocked.map { ["process_path_regex": $0, "action": "reject"] }
        if let refuse = p.othersRefused { rules.append(refuse) }
        // A proxy route that can't run refuses its apps on the local and home networks too: they are refused, not let
        // out there. A Direct website rule the user made still sends that website Direct (its rule, below).
        for match in p.heldProxyMatches {
            rules.append(["process_path_regex": match, "ip_cidr": J.strings(lan + lan6 + p.home + (p.homeTs ? [tailnet] : [])), "action": "reject"])
        }
        if manualRules != nil { rules.append(manualTCPResolverRefusal(production: productionDNS)) }
        rules += [
            ["protocol": "dns", "action": "hijack-dns"],
            // UDP only: the engine never completes a hijacked TCP connection, and apps test "am I online?" with TCP to
            // 8.8.8.8:53. That TCP goes out through the app's own exit like any other connection.
            ["port": 53, "network": "udp", "action": "hijack-dns"],
        ]
        // The app's own tests: each proxy user goes out through its exit only, names resolved there too.
        if p.i.probe != nil {
            // A proxy is given the name itself, over TCP: a lookup first would need UDP through it, which many proxies
            // (ssh -D among them) don't carry, so a working proxy would fail the check.
            let proxies = Set(p.active.filter { $0.socks5 != nil }.map { p.tag($0.id) })
            for (t, dns) in p.probeTags.sorted(by: { $0.key < $1.key }) {
                if !proxies.contains(t) {
                    rules.append(["inbound": .s(probeTag), "auth_user": [.s(t)], "action": "resolve", "server": .s(dns)])
                    rules.append(unspecified)
                }
                rules.append(["inbound": .s(probeTag), "auth_user": [.s(t)], "outbound": .s(t)])
            }
        }
        switch manualRules {
        case .some(.placed(let policy)): rules += manualConnectionRules(policy, p)
        case .some(.restricted(let names)):
            rules += restrictedLocalNames(names, action: ["action": "reject", "no_drop": true], fromTun: true)
        case nil: break
        }
        // A running proxy's own address and port go Direct, whoever connects: never into that proxy itself.
        for r in p.active { if let x = r.socks5 { rules.append(proxyGuard(x)) } }
        rules.append(["process_path_regex": [.s(p.i.selfPattern)], "outbound": "direct"])
        // A running proxy's own program goes Direct before any website rule could send it into that proxy.
        let proxyApps = p.proxyApps
        if !proxyApps.isEmpty { rules.append(["process_path_regex": J.strings(proxyApps), "outbound": "direct"]) }
        rules += network
        // Connections with no program to match (see `Ownerless`): TCP and UDP only, as one rule (an `invert` beside
        // `network` would turn both around and catch ping too).
        let refuseOwnerless = switch p.i.ownerless {
        case .followsDefault: false
        case .refusedWhileBlocking: p.blocking
        case .refusedWhileSplit: p.blocking || s.defaultRoute == DIRECT && p.appsOnExits
        }
        let ownerlessRefusal: J = ["type": "logical", "mode": "and", "action": "reject",
                                   "rules": [["network": ["tcp", "udp"]], ["process_path_regex": ["."], "invert": true]]]
        if refuseOwnerless { rules.append(ownerlessRefusal) }

        // A route's way out: its tailnet sign-in pages direct (before its exit's DNS, which an exit node not yet signed in
        // can't answer), names resolved on its exit, the destination rules again, then the exit. The default route takes
        // what is left, and leaves through the route's `final`.
        func wayOut(_ id: String, _ match: J?, dns: String) {
            func rule(_ fields: [String: J]) -> J { var r = fields; r["process_path_regex"] = match; return .o(r) }
            // A proxy server is given the name itself (a stand-in address comes back as its name): it looks it up.
            if p.proxied(id) { if match != nil { rules.append(rule(["outbound": .s(p.tag(id))])) }; return }
            if p.onTs(id) { rules += tsLogin.map { k, v in rule([k: v, "outbound": "direct"]) } }
            rules.append(rule(["action": "resolve", "server": .s(dns)]))
            rules += network
            // IPv6 literals must fail before entering an IPv4-only tunnel. Named connections keep their resolver.
            if match != nil, p.v4Only(id) { rules.append(rule(["ip_version": 6, "action": "reject"])) }
            if match != nil { rules.append(rule(["outbound": .s(p.tag(id))])) }
        }
        // A website's route beats its app's (a blocked app was refused above, whatever it opens), the most specific
        // website first, Block included: a name under a blocked website with a route of its own takes that route, as
        // one under a routed website does. Unbraid itself went direct above, so a block never cuts it off from what it
        // needs (its update check, a provider's sign-in and server list). Then, as for an app: looked up at the route's
        // exit, the home and LAN rules again, the exit.
        for (id, match) in p.sites {
            func rule(_ fields: [String: J]) -> J { .o(match.merging(fields) { $1 }) }
            if p.refused(site: id) { rules.append(rule(["action": "reject", "no_drop": true])); continue }
            // A website on a Tailscale exit that is itself a sign-in page skips the exit while the sign-in waits.
            if p.onTs(id) { rules += tsLogin.map { k, v in ["type": "logical", "mode": "and", "outbound": "direct", "rules": [.o(match), [k: v]]] } }
            if !p.proxied(id) {
                rules.append(rule(["action": "resolve", "server": .s(p.siteDns(id))]))
                rules += network
            }
            if p.v4Only(id) { rules.append(rule(["ip_version": 6, "action": "reject"])) }
            rules.append(rule(["outbound": .s(p.tag(id))]))
        }
        for (id, match) in p.perApp where id != BLOCK {
            if p.i.blocked.contains(id) { rules.append(["process_path_regex": match, "action": "reject", "no_drop": true]) }
            else { wayOut(id, match, dns: p.dns(id)) }
        }
        if p.deny || p.i.blocked.contains(s.defaultRoute) {
            // Refused before anything is looked up for it: a fake address resolved here would ask the local resolver.
            rules += network
            rules.append(["action": "reject", "no_drop": true])
        } else {
            // A VPN default while an app here leaves another way: a connection with no program may be that app's, so it
            // doesn't take the default's tunnel (see `Ownerless`). Ping keeps following the default.
            if p.i.ownerless == .refusedWhileSplit, !refuseOwnerless, s.defaultRoute != DIRECT, p.appsOffDefault { rules.append(ownerlessRefusal) }
            wayOut(s.defaultRoute, nil, dns: p.defaultDns)
        }

        // Exits are IPv4: IPv6 is captured by the tunnel and refused here, so it fails fast and never leaks beside it.
        rules.append(["ip_version": 6, "action": "reject"])
        // The exception only lifts the split-default restriction. An unavailable route still holds
        // internet ping, and a VPN default never gets a new Direct rule.
        if !p.blocksPing && (p.blocking || s.defaultRoute == DIRECT && p.appsOnExits && !p.usesDirectPing) {
            rules.append(["network": "icmp", "action": "reject"])
        }
        return rules
    }

    /// The tunnels: one endpoint or outbound per shared tunnel, the home WireGuard, and Tailscale.
    private static func transports(_ p: Plan) throws -> (endpoints: [J], outbounds: [J]) {
        let s = p.s
        var endpoints: [J] = []
        var outbounds: [J] = [["type": "direct", "tag": "direct"]]
        for r in p.active {
            guard p.shared[r.id] == "r-\(r.id)", let link = p.i.links[r.id] else { continue }
            switch link {
            case .wg(_, let peer, _, _):
                try requireDisguise(r, link, s)
                let hop = try ssHop(r, peer, s)
                endpoints.append(try wg(p.tag(r.id), peer, r.name, maxMtu: r.imported ? 1280 : 1420, detour: try viaDetour(p, r, peer)))
                // A hop is only ever the WireGuard endpoint's `detour`: no routing rule names it.
                if let v = peer.vmess { outbounds.append(try vmess(p.tag(r.id), v, r.name)) }
                if let hop { outbounds.append(try ss(p.tag(r.id), hop, r.name)) }
            case .ovpn(_, let o):
                let e = try Manual.ovpnEndpoint(p.tag(r.id), o)
                endpoints.append(p.active.contains { p.tag($0.id) == p.tag(r.id) && (p.pushedDns($0) || (s.prefs.effectiveFilter.coversRoutes && s.prefs.effectiveFilter.server?.byName == true && ($0.imported || $0.loc.provider != "nord"))) } ? openVpn(e) : e)
            case .ss(_, let o): outbounds.append(Manual.ssOutbound(p.tag(r.id), o))
            case .socks5(_, let x): outbounds.append(socks5Outbound(p.tag(r.id), x, password: p.i.socks5?[x.item]))
            case .ts: break
            }
        }
        if let w = s.home.wg { endpoints.append(try wg("home-wg", w, "the home network")) }
        if p.tailscale {
            var ts: J = ["type": "tailscale", "tag": .s(tsTag), "state_directory": "tailscale", "hostname": .s(s.tailscaleHostname), "accept_routes": true]
            // Only until the node is enrolled: its identity, sealed, logs it in from then on (`TsEnrolment`).
            if let key = PendingTailscalePermission.key(s.home, active: p.tailscale) { ts["auth_key"] = .s(key) }
            if let raw = s.home.tsControlUrl {
                // Over plain HTTP a network attacker could hand Tailscale a fake control-server key. The same check as
                // the Settings sheet's, so an address saved as "HTTPS://…" by an earlier version works too.
                guard let u = TsLogin.controlUrl(raw) else { throw Fail("Headscale needs an https:// address. Change it in Settings.") }
                ts["control_url"] = .s(u)
            }
            if let x = p.tsExit { ts["exit_node"] = .s(x) }
            // Home alone can acquire an exit during a speed test without rebuilding this endpoint.
            ts["exit_node_allow_lan_access"] = .b(s.prefs.lan)
            endpoints.append(ts)
        }
        return (endpoints, outbounds)
    }

    /// Reverse lookups of private, link-local and unique-local addresses, which unbraid keeps on the local network's
    /// resolver: they are about devices around the Mac, not sites, so they don't follow the apps to a VPN. Public
    /// addresses' go out like any other lookup; the tailnet's go to its resolver while it is reached (`tailnetReverse`).
    static let localReverse = ["10.in-addr.arpa"] + (16...31).map { "\($0).172.in-addr.arpa" }
        + ["168.192.in-addr.arpa", "254.169.in-addr.arpa", "c.f.ip6.arpa", "d.f.ip6.arpa", "8.e.f.ip6.arpa", "9.e.f.ip6.arpa",
           "a.e.f.ip6.arpa", "b.e.f.ip6.arpa"]

    /// Names the local network answers: sent to the local resolver while devices on this network are reached.
    static let localNames = ["local", "lan", "home.arpa", "fritz.box"]

    /// The tailnet's names while it is reached (Reach your tailnet): its own domain (`suffix`, as `tsSuffix` writes it),
    /// and all of ts.net on Tailscale's own server.
    static func tailnetDomains(_ home: Home, suffix: String?) -> [String] {
        Array(Set((officialTs(home) ? ["ts.net"] : []) + [suffix].compactMap { $0 })).sorted()
    }

    /// The names a website's match covers.
    static func names(_ match: [String: J]) -> [String] {
        guard case .a(let list)? = match["domain"] else { return [] }
        return list.compactMap { if case .s(let n) = $0 { n } else { nil } }
    }

    /// The tailnet's reverse zones: 100.64.0.0/10 and Tailscale's IPv6 range fd7a:115c:a1e0::/48 (as Tailscale's MagicDNS
    /// routes them).
    static let tailnetReverse = ["0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa"] + (64...127).map { "\($0).100.in-addr.arpa" }

    /// Resolvers and the order they answer in: lookups from a tunnel and blocked apps' refused, the tailnet's names, local
    /// names, fake addresses for every A/AAAA, then other query types on the asking app's exit, else by the default route.
    private static func dns(_ p: Plan, refusing tunnels: [String], manualRules: ManualRules? = nil) -> J {
        let s = p.s
        var servers: [J] = [["type": "fakeip", "tag": "fake", "inet4_range": .s(ConfigVet.fakeRanges[0])], ["type": "local", "tag": "local"]]
        var pushed = Set<String>()
        let filter = s.prefs.effectiveFilter
        let suffix = tsSuffix(p.i.tsSuffix)
        let domains = tailnetDomains(s.home, suffix: suffix)
        // A filter that lives in a home network is asked through that tunnel, as any connection to its address goes:
        // through a route's own tunnel, or straight out, a home address can't be reached.
        let filterVia = filter.server.flatMap { homeVia(s, $0, tsDomains: domains) }
        if let server = filter.server, (p.defaultDns == "dns-filter" || p.sitesFiltered || p.perApp.contains(where: { $0.id == filteredDirect })) {
            servers.append(filterDns(server, tag: "dns-filter", detour: filterVia, boot: filterVia != nil ? "dns-tailnet" : "local"))
        }
        for r in p.active {
            let link = p.i.links[r.id]
            if let server = filter.server, filter.routes {
                guard pushed.insert("filter-\(p.tag(r.id))").inserted else { continue }
                // At home: no lookup of its name on the route first (a tailnet name is the tailnet resolver's to answer).
                // Never for a proxy server: its apps' lookups go through the proxy, not a home tunnel.
                if let filterVia, r.socks5 == nil { servers.append(filterDns(server, tag: p.dns(r.id), detour: filterVia, boot: "dns-tailnet")); continue }
                let boot = "boot-\(p.tag(r.id))"
                if server.byName, pushed.insert(boot).inserted {
                    if case .ovpn = link, r.imported || r.loc.provider != "nord" {
                        servers.append(["type": "openvpn", "tag": .s(boot), "endpoint": .s(p.tag(r.id)), "accept_default_resolvers": true, "fallback_server": "9.9.9.9"])
                    } else {
                        servers.append(["type": "udp", "tag": .s(boot), "server": .s(dnsServer(s, r, link, providerBlocking: false)), "detour": .s(p.tag(r.id))])
                    }
                }
                servers.append(filterDns(server, tag: p.dns(r.id), detour: p.tag(r.id), boot: boot))
            } else if case .ovpn = link, p.pushedDns(r) {
                guard pushed.insert(p.tag(r.id)).inserted else { continue }
                servers.append(["type": "openvpn", "tag": .s(p.dns(r.id)), "endpoint": .s(p.tag(r.id)), "accept_default_resolvers": true, "fallback_server": "9.9.9.9"])
            } else {
                servers.append(["type": "udp", "tag": .s(p.dns(r.id)), "server": .s(dnsServer(s, r, link)), "detour": .s(p.tag(r.id))])
            }
        }
        if p.homeTs { servers.append(["type": "tailscale", "tag": "dns-tailnet", "endpoint": .s(tsTag), "accept_default_resolvers": false]) }

        var rules: [J] = []
        let manual: ManualPolicy? = if case .placed(let policy)? = manualRules { policy } else { nil }
        // Lookups from a tunnel's far side (a tailnet peer asking through Tailscale's peer API) are never answered.
        if !tunnels.isEmpty { rules.append(["inbound": J.strings(tunnels), "action": "predefined", "rcode": "REFUSED"]) }
        // Blocked apps first, before any exception: a lookup sent straight to the tunnel's resolver (any type, TXT and
        // the like included) would otherwise be a way out. Their lookups through mDNSResponder can't be told apart from
        // anyone else's and follow the rules below; the addresses they get lead nowhere for them.
        rules += p.blocked.map { ["process_path_regex": $0, "action": "predefined", "rcode": "REFUSED"] }
        if case .restricted(let names)? = manualRules {
            rules += restrictedLocalNames(names, action: ["action": "predefined", "rcode": "REFUSED"])
        }
        if let manual {
            for match in p.manualProxyMatches {
                rules.append(ruleAnd([manual.scope, ["process_path_regex": match]], action: dnsRefusal))
            }
            rules += manual.blockedSites.map { ruleAnd($0, action: dnsRefusal) }
        }
        // Websites' lookups, in three groups the engine takes in order. Addresses are stand-ins, as for any name, blocked
        // websites' too: a lookup can't tell unbraid's own (made through the system resolver, like every app's) from
        // another app's, so the block is made where it can, refusing the connection; unbraid's own went direct before
        // it. HTTPS and SVCB records can carry addresses (hints) a browser would connect to as they are: not stand-in
        // addresses, so the engine couldn't tell the website and its app's route would carry it. They are answered
        // empty, at the price of those records' hints, protocol parameters and Encrypted Client Hello keys. Other types
        // (TXT, SRV…) are asked at the website's exit, never the app's or the default's, and refused for a refused one.
        func site(_ id: String, _ match: [String: J], except: [String] = [], only: J? = nil) {
            // A name under it with a rule of its own (the most specific wins) is left to that rule.
            func rule(_ type: [String: J], _ action: [String: J]) -> J {
                let own = match.merging(type) { $1 }
                var extra = [only].compactMap { $0 }
                if !except.isEmpty { extra.insert(dnsOutsideSites(except), at: 0) }
                return extra.isEmpty ? .o(own.merging(action) { $1 }) : ruleAnd([.o(own)] + extra, action: action)
            }
            rules.append(rule(["query_type": ["A", "AAAA"]], ["server": "fake", "rewrite_ttl": 1]))
            rules.append(rule(["query_type": ["HTTPS", "SVCB"]], ["action": "predefined", "rcode": "NOERROR"]))
            rules.append(rule([:], p.refused(site: id) ? ["action": "predefined", "rcode": "REFUSED"] : ["server": .s(p.siteDns(id))]))
        }
        // First the blocked websites: a block holds before every exception below, on the local network and in the
        // tailnet too, and under a website with a route of its own. A name under it with a route of its own that applies
        // is left out of it, to its own rule (the most specific wins, as in routing).
        // A stale fallback has only Direct and Block, with no tailnet resolver. Its Direct exceptions can go
        // beside their parents in specificity order, using the simple DNS rules the fallback validator accepts.
        let laterSites = p.i.fallback == nil ? p.sites.filter { $0.id != BLOCK } : []
        let routed = laterSites.flatMap { Self.names($0.match) }
        for (id, match) in p.sites where id == BLOCK || p.i.fallback != nil {
            let names = Self.names(match)
            site(id, match, except: routed.filter { r in names.contains { r.hasSuffix("." + $0) } },
                 only: manual?.outsideScope)
        }
        // Then the names the tailnet and the local network answer themselves, so a website above one of them (a public
        // example.org above a tailnet's tail.example.org) never takes their lookups, nor does one in them.
        let trusted: J? = if p.homeTs {
            domains.isEmpty ? nil : ["domain_suffix": J.strings(domains), "server": "dns-tailnet"]
        } else if let suffix {
            // Pause and deny-all keep the search domain, so short names still end here while Tailscale is off.
            ["domain_suffix": [.s(suffix)], "action": "predefined", "rcode": "NXDOMAIN"]
        } else { nil }
        let explicitReverse = manual?.entries.map(\.name).filter(TsDns.isReverse) ?? []
        let deferTrusted = (trusted?["domain_suffix"]?.strs ?? []).contains { suffix in
            explicitReverse.contains { Sites.under($0, suffix) || Sites.under(suffix, $0) }
        }
        if let trusted, !deferTrusted { rules.append(trusted) }
        // Explicit reverse refusals must take precedence over the built-in reverse zones.
        let reverse: J = ["domain_suffix": J.strings(tailnetReverse), "server": "dns-tailnet"]
        if p.homeTs && explicitReverse.isEmpty { rules.append(reverse) }
        if let manual { appendManualDNS(manual.entries, to: &rules, servers: &servers) }
        if let trusted, deferTrusted { rules.append(trusted) }
        if p.homeTs && !explicitReverse.isEmpty { rules.append(reverse) }
        if s.prefs.lan { rules.append(["domain_suffix": J.strings(localNames), "server": "local"]) }
        // With LAN access off too: it decides which apps reach those devices, not whose resolver names them.
        rules.append(["query_type": ["PTR"], "domain_suffix": J.strings(localReverse), "server": "local"])
        // Then the websites with a route of their own or Direct, the most specific first as in routing.
        for (id, match) in laterSites { site(id, match) }
        rules.append(["query_type": ["A", "AAAA"], "server": "fake", "rewrite_ttl": 1])
        // Other query types (HTTPS, SVCB, TXT, SRV…) go to the asking app's own route, not the default one.
        for (id, match) in p.perApp where id != BLOCK {
            if p.i.blocked.contains(id) { rules.append(["process_path_regex": match, "action": "predefined", "rcode": "REFUSED"]) }
            else { rules.append(["process_path_regex": match, "server": .s(p.dns(id))]) }
        }
        // Most apps resolve through mDNSResponder, which matches no app above, so the rest take the default route's
        // resolver: with Direct as the default the local one, which keeps service discovery, Kerberos and captive portals
        // working, at the price that an app on a VPN asking the system for TXT or SRV asks the ISP's. HTTPS and SVCB
        // lookups, made for most sites a browser opens, would show the ISP the sites an app on a VPN or a blocked app
        // visits: they are answered empty instead, which costs those connections the records' hints, protocol parameters
        // and Encrypted Client Hello keys.
        // The Direct filter answers from this Mac's own address just as the local resolver does.
        if (p.defaultDns == "local" || p.defaultDns == "dns-filter") && (p.blocking || p.appsOnExits) {
            rules.append(["query_type": ["HTTPS", "SVCB"], "action": "predefined", "rcode": "NOERROR"])
        }
        if p.deny || p.i.blocked.contains(s.defaultRoute) { rules.append(["action": "predefined", "rcode": "REFUSED"]) }

        return [
            "servers": .a(servers), "rules": .a(rules), "final": .s(p.defaultDns), "strategy": "ipv4_only",
            // A slow or re-handshaking exit must not hold every app's new connections: answer from the cache (stale at
            // most an hour) and refresh in the background; give up on a lookup sooner than the 10 s default.
            "optimistic": ["enabled": true, "timeout": "1h"], "timeout": "5s", "cache_capacity": 4096,
        ]
    }

    private static let dnsRefusal: [String: J] = ["action": "reject"]

    private static func ruleAnd(_ match: [J], action: [String: J] = [:]) -> J {
        .o(["type": "logical", "mode": "and", "rules": .a(match)].merging(action) { $1 })
    }

    private static func dnsOutsideSites(_ names: [String]) -> J {
        ["domain": J.strings(names), "domain_suffix": J.strings(names.map { "." + $0 }), "invert": true]
    }

    private static func nameCarve(_ rule: J, excluding: String?) -> J {
        guard let excluding, var match = rule.obj else { return rule }
        var action: [String: J] = [:]
        for key in ConfigVet.localNameActionKeys { action[key] = match.removeValue(forKey: key) }
        return ruleAnd([.o(match), ["domain_suffix": [.s(excluding)], "invert": true]], action: action)
    }

    private static func restrictedLocalNames(_ entries: [DnsRules.EffectiveRule], action: [String: J], fromTun: Bool = false) -> [J] {
        func refusal(_ names: [String]) -> J {
            var rule = action
            rule["domain_suffix"] = J.strings(names)
            if fromTun { rule["inbound"] = "tun" }
            return .o(rule)
        }
        let plain = entries.filter { $0.excluding == nil }.map(\.names)
        return (plain.isEmpty ? [] : [refusal(plain)]) + entries.compactMap { entry in
            entry.excluding.map { nameCarve(refusal([entry.names]), excluding: $0) }
        }
    }

    private static func appendManualDNS(_ entries: [ManualEntry], to rules: inout [J], servers: inout [J]) {
        let addresses: J = ["A", "AAAA"]
        for entry in entries {
            let name: J = [.s(entry.name)]
            guard let path = entry.path else {
                rules.append(nameCarve(["domain_suffix": name, "action": "reject"], excluding: entry.excluding))
                continue
            }
            let tag = J.s(entry.tag)
            if let address = entry.address {
                servers.append(["type": "udp", "tag": tag, "server": .s(address), "detour": .s(path.endpoint)])
            }
            let group: [J] = [
                ["domain_suffix": name, "query_type": ["HTTPS", "SVCB"], "action": "predefined", "rcode": "NOERROR"],
                ["domain_suffix": name, "query_type": addresses, "action": "evaluate", "server": tag, "disable_optimistic_cache": true],
                ruleAnd([["domain_suffix": name, "query_type": addresses], ["match_response": true, "ip_accept_any": true]],
                        action: ["server": "fake", "rewrite_ttl": 1]),
                ["domain_suffix": name, "query_type": addresses, "match_response": true, "action": "respond"],
                ["domain_suffix": name, "query_type": addresses, "action": "reject"],
                ["domain_suffix": name, "server": tag, "disable_cache": true],
            ]
            rules += group.map { nameCarve($0, excluding: entry.excluding) }
        }
    }

    private struct ManualEntry {
        struct Path {
            let endpoint: String
            let carries: [String]
        }

        let name: String
        let excluding: String?
        let address: String?
        let tag: String
        let path: Path?
    }

    private enum ManualRules {
        case placed(ManualPolicy)
        case restricted([DnsRules.EffectiveRule])
    }

    private struct ManualPolicy {
        let entries: [ManualEntry]
        let scope: J
        let outsideScope: J
        let protectedNames: J?
        let blockedSites: [[J]]

        init(_ rules: [DnsRules.EffectiveRule], _ p: Plan, tunnels: [String], defaultTunnel: String?) {
            entries = rules.enumerated().map { index, rule in
                let tag = "dns-rule-\(index)"
                let destination: (address: String?, tag: String, path: ManualEntry.Path?)
                let tailnetPath: ManualEntry.Path? = p.homeTs
                    ? .init(endpoint: Compiler.tsTag, carries: p.tsExit == nil ? Compiler.privateRanges : ["0.0.0.0/0"])
                    : nil
                switch rule.action {
                case .manual(let saved):
                    destination = (saved.server, tag, Compiler.manualPath(saved, p))
                case .tailnetResolver:
                    destination = (nil, "dns-tailnet", tailnetPath)
                case .tailnet(let server):
                    destination = (server, tag, tailnetPath)
                case .defaultTunnel(let server):
                    destination = (server, tag, ConfigVet.previewOutsideResolver(server) ? tailnetPath.flatMap { _ in
                        defaultTunnel.map { .init(endpoint: $0, carries: ["0.0.0.0/0"]) }
                    } : nil)
                case .refuse:
                    destination = (nil, tag, nil)
                }
                let path = destination.path.flatMap { tunnels.contains($0.endpoint) || $0.endpoint == defaultTunnel ? $0 : nil }
                return ManualEntry(name: rule.names, excluding: rule.excluding, address: destination.address, tag: destination.tag, path: path)
            }

            let plain = rules.filter { $0.excluding == nil }.map(\.names).sorted()
            let carved = rules.sorted { $0.names < $1.names }.compactMap { rule in
                rule.excluding.map { Compiler.nameCarve(["domain_suffix": [.s(rule.names)]], excluding: $0) }
            }
            let plainMatch: J = ["domain_suffix": J.strings(plain)]
            let manualNames: J = carved.isEmpty ? plainMatch
                : ["type": "logical", "mode": "or", "rules": .a((plain.isEmpty ? [] : [plainMatch]) + carved)]
            let suffix = Compiler.tsSuffix(p.i.tsSuffix)
            let trusted = p.homeTs ? Compiler.tailnetDomains(p.s.home, suffix: suffix) : [suffix].compactMap { $0 }
            if trusted.isEmpty {
                scope = manualNames
                protectedNames = nil
            } else {
                scope = Compiler.ruleAnd([manualNames, ["domain_suffix": J.strings(trusted), "invert": true]])
                protectedNames = Compiler.ruleAnd([manualNames, ["domain_suffix": J.strings(trusted)]])
            }
            var outside = scope
            outside["invert"] = true
            outsideScope = outside

            let matchingScope = scope
            let exceptions = p.s.sites.compactMap { name, id -> String? in
                let own = Sites.ownNetwork(name, tailnet: p.i.websiteDomain)
                let usable = id == DIRECT || p.active.contains { $0.id == id }
                return Sites.isClean(name) && (own == nil || own == .device) && usable && !p.refused(site: id) ? name : nil
            }.sorted()
            blockedSites = p.sites.compactMap { id, match in
                guard id == BLOCK else { return nil }
                let parents = Compiler.names(match)
                let children = exceptions.filter { child in parents.contains { child.hasSuffix("." + $0) } }
                var criteria = [J.o(match), matchingScope]
                if !children.isEmpty { criteria.append(Compiler.dnsOutsideSites(children)) }
                return criteria
            }
        }
    }

    private static func manualPath(_ rule: DnsRule, _ p: Plan) -> ManualEntry.Path? {
        switch rule.via {
        case .wireGuard:
            guard let wg = p.s.home.wg else { return nil }
            let allowed = Set(wg.allowedIps.compactMap(canonical))
            let all = allowed.contains("0.0.0.0/0") || ["0.0.0.0/1", "128.0.0.0/1"].allSatisfy(allowed.contains)
            let home = homeCidrs(wg)
            guard all || home.contains(where: { within(rule.server, $0) }) else { return nil }
            return .init(endpoint: "home-wg", carries: all ? ["0.0.0.0/0"] : allowed.union(home).sorted())
        case .tailscale:
            let home = [tailnet] + homeSubnets(p.s)
            guard p.homeTs, home.contains(where: { within(rule.server, $0) }) else { return nil }
            return .init(endpoint: tsTag, carries: p.tsExit == nil ? privateRanges : ["0.0.0.0/0"])
        }
    }

    private static func manualConnectionRules(_ manual: ManualPolicy, _ p: Plan) -> [J] {
        let reject: [String: J] = ["action": "reject", "no_drop": true]
        let ingress: J = ["inbound": "tun"]
        var rules: [J] = []
        for match in p.manualProxyMatches {
            rules.append(ruleAnd([ingress, manual.scope, ["process_path_regex": match]], action: reject))
        }
        rules += manual.blockedSites.map { ruleAnd([ingress] + $0, action: reject) }
        // While an app is blocked or held, also when it is only remembered: the validator can tell that from the
        // config (`ConfigVet.check(_:allowManualPreview:)`), not whether the app is on this Mac now.
        if p.blocking || p.perApp.contains(where: { $0.id == BLOCK || p.i.blocked.contains($0.id) }) {
            rules.append(ruleAnd([ingress, manual.scope, ["network": ["tcp", "udp"]],
                                 ["process_path_regex": ["."], "invert": true]], action: reject))
        }
        if let protectedNames = manual.protectedNames { rules.append(ruleAnd([ingress, protectedNames], action: reject)) }
        for entry in manual.entries {
            let match: [String: J] = ["inbound": "tun", "domain_suffix": J.strings([entry.name])]
            var group: [J] = []
            if let path = entry.path {
                group.append(.o(match.merging(["action": "resolve", "server": .s(entry.tag), "strategy": "ipv4_only",
                                                "disable_optimistic_cache": true]) { $1 }))
                group.append(ruleAnd([.o(match), ["ip_cidr": J.strings(path.carries)]], action: ["outbound": .s(path.endpoint)]))
            }
            group.append(.o(match.merging(reject) { $1 }))
            rules += group.map { nameCarve($0, excluding: entry.excluding) }
        }
        return rules
    }

    private static func manualTCPResolverRefusal(production: Bool) -> J {
        // The production form gives ConfigVet an explicit grammar boundary while keeping the same inbound match.
        ["inbound": production ? ["tun"] : "tun", "network": "tcp", "port": 53,
         "ip_cidr": ["172.19.0.2/32", "fdfe:dcba:9876::2/128"], "action": "reject", "no_drop": true]
    }

    private static func filterDns(_ server: FilterServer, tag: String, detour: String?, boot: String) -> J {
        var dns: J = ["type": .s(server.path != nil ? "https" : server.tls != nil ? "tls" : "udp"),
                      "tag": .s(tag), "server": .s(server.address), "server_port": .i(server.port)]
        if let path = server.path { dns["path"] = .s(path) }
        if server.path != nil || server.tls != nil {
            var tls: J = ["enabled": true]
            if let name = server.tls { tls["server_name"] = .s(name) }
            dns["tls"] = tls
        }
        if server.byName { dns["domain_resolver"] = .s(boot) }
        if let detour { dns["detour"] = .s(detour) }
        return dns
    }

    /// The tun, and the app's own test proxy when there is a tunnel to test.
    private static func inbounds(_ p: Plan) -> [J] {
        let s = p.s
        var tun: J = [
            "type": "tun", "tag": "tun", "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"], "mtu": 9000,
            "auto_route": true, "strict_route": true, "stack": "gvisor",
            // UDP that reaches the engine's NAT (through `direct` or Shadowsocks, and VPN traffic that misses the per-flow
            // path: a fragmented datagram, Tailscale before it has an address) gets a session per destination address and
            // port, each judged on its own: one socket's datagrams to another destination never ride the route its first
            // one took (a LAN address, say), and each fake address is translated (a session translates only its first).
            // Reuse of the very same source and destination can still inherit a session's route. It costs Direct and
            // Shadowsocks their endpoint-independent mapping (peer-to-peer hole punching), even with nothing on a VPN.
            "udp_mapping": "address_and_port_dependent",
            // Idle UDP sessions and flows are forgotten after this (TCP has its own timers; DNS, QUIC and STUN shorter
            // ones). Each `direct` session holds a socket, so per-destination sessions must not linger for long.
            "udp_timeout": "5m",
            // The tunnel's own IPv4 subnet, so its resolver (the nameserver in /etc/resolv.conf) is reached through the
            // tunnel: it lies inside 172.16.0.0/12, which LAN access excludes, and the longer prefix wins. (IPv6 routes are
            // set by the extension itself, which keeps ::/0 whole: Tunnel/Platform.swift.)
            "route_address": J.strings(["0.0.0.0/0", "::/0", "172.19.0.0/30"] + p.home),
        ]
        // LAN bypasses the tunnel only with the kill switch off (see Setup.lanBypassesTunnel, which the profile follows
        // too); home subnets reached through a tunnel stay routed (the longer prefix wins). With an app blocked it enters,
        // so the block holds there too, and the LAN rule sends everyone else's LAN direct.
        if s.lanBypassesTunnel {
            tun["route_exclude_address"] = J.strings(lan.filter { !p.home.contains($0) } + lan6)
        }
        var inbounds: [J] = [tun]
        // No tunnel to test, no inbound: sing-box would run a proxy with an empty user list unauthenticated.
        if let probe = p.i.probe, !p.probeTags.isEmpty {
            inbounds.append(["type": "mixed", "tag": .s(probeTag), "listen": "127.0.0.1", "listen_port": .i(probe.port),
                             "users": .a(p.probeTags.keys.sorted().map { ["username": .s($0), "password": .s(probe.password)] })])
        }
        return inbounds
    }

    // MARK: - Helpers

    /// Private ranges only: a home tunnel must never capture public traffic meant for an exit.
    private static let privateRanges = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"]

    /// Parsed while the user types: any text, a lone "/" included, must come back nil rather than trap.
    private static func ipv4(_ cidr: String) -> (UInt32, Int)? {
        let parts = cidr.split(separator: "/", omittingEmptySubsequences: false)
        guard (1...2).contains(parts.count), let octets = Catalog.Entry.octets(String(parts[0])) else { return nil }
        let prefix = parts.count == 2 ? String(parts[1]) : "32"
        guard !prefix.isEmpty, prefix.allSatisfy({ $0.isASCII && $0.isNumber }), let len = Int(prefix), (0...32).contains(len) else { return nil }
        return (octets.reduce(UInt32(0)) { $0 << 8 | UInt32($1) }, len)
    }

    static func canonical(_ cidr: String) -> String? {
        guard let (ip, len) = ipv4(cidr) else { return nil }
        let net = len == 0 ? 0 : ip & (~UInt32(0) << UInt32(32 - len))
        return (0..<4).reversed().map { String(net >> UInt32($0 * 8) & 255) }.joined(separator: ".") + "/\(len)"
    }

    private static func homeSubnets(_ s: Setup) -> [String] {
        var seen: Set<String> = []
        return s.home.subnets.compactMap(canonical).filter { isPrivate($0) && seen.insert($0).inserted }
    }

    /// True when the whole of `cidr` lies inside a private IPv4 range.
    static func isPrivate(_ cidr: String) -> Bool { privateRanges.contains { within(cidr, $0) } }

    /// True when the whole of IPv4 address or network `cidr` lies inside `range`.
    private static func within(_ cidr: String, _ range: String) -> Bool {
        guard let (a, l) = ipv4(cidr), let (b, m) = ipv4(range) else { return false }
        return l >= m && (m == 0 || (a ^ b) >> UInt32(32 - m) == 0)
    }

    /// The home tunnel that reaches DNS server `d`, or nil when it is out on the internet: the home WireGuard tunnel or
    /// the tailnet for an address inside it, the tailnet for a name its DNS answers (`tsDomains`). The same order as
    /// for an app's connection to that address. The local network is left out: there the address is whoever holds it.
    static func homeVia(_ s: Setup, _ d: FilterServer, tsDomains: [String]? = nil) -> String? {
        if let w = s.home.wg, homeCidrs(w).contains(where: { within(d.address, $0) }) { return "home-wg" }
        guard s.home.tailscale else { return nil }
        // On Tailscale's own control server all of ts.net is the tailnet's; on another, only the domain the user accepted.
        let domains = tsDomains ?? (officialTs(s.home) ? ["ts.net"] : [trustedStoredSuffix(s.home)].compactMap { $0 })
        let name = d.address.lowercased()
        return ([tailnet] + homeSubnets(s)).contains { within(d.address, $0) } || d.byName && domains.contains { name == $0 || name.hasSuffix("." + $0) } ? tsTag : nil
    }

    /// How the user's own DNS server is reached when it lives at home, or what that still needs; nil when it is out
    /// on the internet or none is set. Shown under its field.
    static func ownDnsReach(_ s: Setup) -> String? {
        let filter = s.prefs.effectiveFilter
        guard filter.id == "own", let d = filter.server else { return nil }
        if let via = homeVia(s, d) { return via == tsTag ? "Reached through Tailscale" : "Reached through your home tunnel" }
        var on = s
        on.home.tailscale = true
        return homeVia(on, d) != nil ? "Needs Home through Tailscale on, under Tailscale" : nil
    }

    /// Networks to send through the home tunnel: its private AllowedIPs, else the interface's own subnet.
    static func homeCidrs(_ p: WgPeer) -> [String] {
        func ranges(_ values: [String]) -> [String] {
            var seen: Set<String> = []
            return values.compactMap(canonical).filter { isPrivate($0) && seen.insert($0).inserted }
        }
        let allowed = ranges(p.allowedIps)
        return allowed.isEmpty ? ranges(p.address) : allowed
    }

    /// Resolver inside a route's tunnel: custom DNS, else the provider's blocking resolver if asked, else the tunnel's
    /// own, else Nord's (filtering when Threat Protection Lite is on), else Quad9.
    private static func dnsServer(_ s: Setup, _ r: Route, _ link: Link?, providerBlocking: Bool = true) -> String {
        let provider = r.imported ? nil : r.loc.provider
        if providerBlocking, let p = provider, s.protects(r), let f = Providers.get(p)?.blockingDns({ s.opt(p, $0) }) { return f }
        if case .wg(_, let peer, _, _) = link, let d = peer.dns.first { return d }
        return provider == "nord" ? nordDns : "9.9.9.9"
    }

    /// The tunnel a Via route's WireGuard tunnel goes through: its entry's, always. A route whose Via can't be used, whose
    /// entry has no tunnel here (blocked or missing), or that is disguised (V2Ray and Via are never combined) is refused:
    /// it is never compiled to go straight to its server instead. Nil for a route without a Via (or one that goes by the
    /// provider's own multi-hop, which is a single tunnel to another address).
    private static func viaDetour(_ p: Plan, _ r: Route, _ peer: WgPeer) throws -> String? {
        if let why = p.s.viaProblem(r) { throw Fail(why) }
        guard let v = r.via else { return nil }
        if r.viaNative {
            // One tunnel to the exit's forwarding port at the entry's address: without that address it would be a plain
            // tunnel to the exit itself.
            guard peer.hopEntry != nil, peer.vmess == nil, peer.ss == nil else { throw Fail("\(r.name): its multi-hop isn't set up") }
            return nil
        }
        guard peer.vmess == nil, peer.ss == nil else { throw Fail("\(r.name): Disguise doesn't work with Via yet. Turn Disguise off, or remove the Via") }
        guard !p.i.blocked.contains(v), let tag = p.shared[v], case .wg(_, let entry, _, _)? = p.i.links[v] else { throw Fail("\(r.name): its Via isn't connected") }
        guard entry.vmess == nil, entry.ss == nil else { throw Fail("\(r.name): Disguise doesn't work with Via yet. Turn Disguise off, or remove the Via") }
        return tag
    }

    /// The engine's error for a bad key quotes it, so every key is checked here and never named.
    private static func wg(_ tag: String, _ p: WgPeer, _ name: String, maxMtu: Int = 1280, detour: String? = nil) throws -> J {
        guard validWgKey(p.privateKey), validWgKey(p.publicKey), p.presharedKey.map(validWgKey) ?? true else {
            throw Fail("Invalid WireGuard key for \(name)")
        }
        // Split at the last colon: "[2001:db8::1]:51820" has empty parts that a split would drop ("2001:db8:1").
        let colon = p.endpoint.lastIndex(of: ":") ?? p.endpoint.endIndex
        let host = String(p.endpoint[..<colon]).trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        let port = colon < p.endpoint.endIndex ? Int(p.endpoint[p.endpoint.index(after: colon)...]) : nil
        // A Shadowsocks hop carries the packets to the relay itself: the engine dials this Mac's own loopback, on the relay's
        // WireGuard port (no hop sends to a default instead). The link keeps the relay's address.
        if p.ss != nil {
            guard colon < p.endpoint.endIndex, let port, (1...65535).contains(port),
                  p.endpoint[p.endpoint.index(after: colon)...].allSatisfy({ $0.isASCII && $0.isNumber }) else {
                throw Fail("\(name): Invalid WireGuard port for its Shadowsocks hop")
            }
        }
        guard p.vmess == nil || p.ss == nil else { throw Fail("\(name): A tunnel can't use two disguises") }
        var peer: J = ["address": .s(p.ss != nil ? "127.0.0.1" : host), "port": .i(port ?? 51820), "public_key": .s(p.publicKey),
                       "allowed_ips": ["0.0.0.0/0"]]
        if (p.keepalive ?? 25) > 0 { peer["persistent_keepalive_interval"] = .i(p.keepalive ?? 25) }
        if let psk = p.presharedKey { peer["pre_shared_key"] = .s(psk) }
        // 1280 fits every path (tethering, 464XLAT); 1420 makes 1480-byte packets that stall big uploads there.
        var endpoint: J = ["type": "wireguard", "tag": .s(tag), "mtu": .i(min(p.mtu, maxMtu)), "address": J.strings(p.address),
                           "private_key": .s(p.privateKey), "peers": [peer]]
        if p.junk > 0 { endpoint["junk"] = .i(min(p.junk, 16)) }
        if p.vmess != nil { endpoint["detour"] = .s(vmessTag(tag)) }
        else if p.ss != nil { endpoint["detour"] = .s(ssTag(tag)) }
        else if let detour { endpoint["detour"] = .s(detour) }
        return endpoint
    }

    static func vmessTag(_ tunnel: String) -> String { "v2-\(tunnel)" }

    /// The V2Ray hop of a disguised tunnel: VMess over plain TCP with an HTTP request header, as IVPN's own apps send it.
    private static func vmess(_ tunnel: String, _ v: Vmess, _ name: String) throws -> J {
        guard v.valid else { throw Fail("Invalid V2Ray server for \(name)") }
        return ["type": "vmess", "tag": .s(vmessTag(tunnel)), "server": .s(v.server), "server_port": .i(v.port), "uuid": .s(v.uuid),
                "security": "none", "alter_id": 0,
                "transport": ["type": "http", "method": "GET", "path": "/", "host": J.strings(["www.inet-telecom.com"]),
                              "headers": ["Accept-Encoding": "gzip, deflate", "Connection": "keep-alive", "Pragma": "no-cache",
                                          "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/53.0.2785.143 Safari/537.36"]]]
    }

    static func ssTag(_ tunnel: String) -> String { "ss-\(tunnel)" }

    /// The UDP Shadowsocks hop of a disguised Mullvad tunnel: its WireGuard peer is the relay itself, behind this hop.
    private static func ss(_ tunnel: String, _ h: SsHop, _ name: String) throws -> J {
        guard h.valid else { throw Fail("Invalid Shadowsocks hop for \(name)") }
        return ["type": "shadowsocks", "tag": .s(ssTag(tunnel)), "server": .s(h.server), "server_port": .i(h.port), "method": .s(h.method),
                "password": .s(h.password), "network": "udp"]
    }

    private static let openVpnRouting = ["route ", "route-ipv6 ", "route-metric", "redirect-gateway", "redirect-private", "block-ipv6", "block-outside-dns"]

    /// Manual builds OpenVPN endpoints with `route_no_pull`, which also drops the pushed DNS. Here the server's routes
    /// stay ignored (sing-box's own rules steer traffic) but its DNS is kept, for the `openvpn` DNS server.
    private static func openVpn(_ e: J) -> J {
        var o = e.obj ?? [:]
        o["route_no_pull"] = nil
        o["pull_filters"] = .a(openVpnRouting.map { ["action": "ignore", "text": .s($0)] } + (e["pull_filters"]?.list ?? []))
        return .o(o)
    }

    /// A MagicDNS suffix as Tailscale reports it ("tail1234.ts.net." or a Headscale base domain), or nil if unusable.
    static func tsSuffix(_ raw: String?) -> String? {
        guard let s = raw?.trimmingCharacters(in: .whitespaces).lowercased().trimmingCharacters(in: CharacterSet(charactersIn: ".")),
              s.wholeMatch(of: /[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+/) != nil, s != "ts.net" else { return nil }
        // A control server could report "co.uk" and take every lookup under it to the tailnet's resolver: a tailnet's
        // domain has at least two labels and is not a public suffix of the usual country form. Any other (a registrable
        // domain such as apple.com) still needs the user's yes, unless it is Tailscale's own (see Store.tsSuffix).
        guard s.wholeMatch(of: /(co|com|net|org|gov|edu|ac|or|ne|go)\.[a-z]{2}/) == nil else { return nil }
        return s
    }

    /// Tailscale's own domain for a tailnet: all of ts.net goes to the tailnet's resolver anyway while Tailscale runs.
    static func trustedStoredSuffix(_ home: Home) -> String? {
        guard let suffix = home.tsSuffix else { return nil }
        if !officialTs(home) && tsSuffixIsTailscales(suffix) && !home.tsSuffixConfirmed { return nil }
        return suffix
    }

    static func officialTs(_ home: Home) -> Bool {
        home.tsControlUrl == nil || TsLogin.normalized(URL(string: home.tsControlUrl ?? "")?.host).map { $0 == "tailscale.com" || $0.hasSuffix(".tailscale.com") } == true
    }

    static func tsSuffixIsTailscales(_ suffix: String) -> Bool { suffix.hasSuffix(".ts.net") }

    private static func sha(_ s: String) -> String { SHA256.hash(data: Data(s.utf8)).map { String(format: "%02x", $0) }.joined() }

    /// Same key = same physical exit with the same credentials, whichever route asked for it.
    static func linkKey(_ r: Route, _ l: Link) -> String {
        switch l {
        // Everything that defines the tunnel: a newer preshared key, address or MTU is another tunnel, not the first one's.
        // A tunnel through another route is a tunnel of its own, never shared with one that goes straight there.
        case .wg(_, let p, _, _): wgKey(p, maxMtu: r.imported ? 1280 : 1420) + (r.via.map { "|via=\($0)" } ?? "")
        // Same remotes but another protocol, CA or login is another tunnel: compare the whole profile.
        case .ovpn(_, let p): ["ovpn", sha(p.config), p.username, sha(p.password)].joined(separator: "|")
        case .ss(_, let p): ["ss", p.server, String(p.port), p.method, sha(p.password), p.plugin ?? "", sha(p.pluginOpts ?? "")].joined(separator: "|")
        // Its own keychain item is its own login, whatever the two passwords are.
        case .socks5(_, let x): ["socks5", x.host, String(x.port), x.username ?? "", x.item].joined(separator: "|")
        case .ts: "ts"
        }
    }

    static let clashMessage = "Another of your WireGuard connections uses this key on the same server with other settings. Use one config for both."

    private static func wgHost(_ p: WgPeer) -> String {
        guard let colon = p.endpoint.lastIndex(of: ":") else { return p.endpoint.lowercased() }
        let host = p.endpoint[..<colon].trimmingCharacters(in: CharacterSet(charactersIn: "[]")).lowercased()
        guard !host.utf8.contains(0) else { return host }
        var address6 = in6_addr()
        var address4 = in_addr()
        var output = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        if inet_pton(AF_INET6, host, &address6) == 1, inet_ntop(AF_INET6, &address6, &output, socklen_t(output.count)) != nil {
            return String(decoding: output.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        }
        let parts = host.split(separator: ".", omittingEmptySubsequences: false)
        let strictIPv4 = parts.count == 4 && parts.allSatisfy { part in
            !part.isEmpty && (part.count == 1 || part.first != "0") && part.utf8.allSatisfy { (48...57).contains($0) }
        }
        if strictIPv4, inet_pton(AF_INET, host, &address4) == 1, inet_ntop(AF_INET, &address4, &output, socklen_t(output.count)) != nil {
            return String(decoding: output.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        }
        return host
    }

    private static func wgKey(_ p: WgPeer, maxMtu: Int = 1280) -> String {
        let port = p.endpoint.lastIndex(of: ":").map { String(p.endpoint[p.endpoint.index(after: $0)...]) } ?? ""
        let key = ["wg", wgHost(p), port, p.publicKey, sha(p.privateKey), sha(p.presharedKey ?? ""),
                   p.address.joined(separator: ","), String(min(p.mtu, maxMtu)), String(p.keepalive ?? 25), String(min(max(p.junk, 0), 16)),
                   p.vmess.map { "\($0.server):\($0.port):\($0.uuid.lowercased())" } ?? ""].joined(separator: "|")
        // The whole hop is part of the tunnel, its password hashed. Only a tunnel with one gets the extra part, so every
        // other tunnel's key is what it was.
        return key + (p.ss.map { "|ss=\($0.server):\($0.port):\($0.method):\(sha($0.password))" } ?? "")
    }

    static func clashes(_ s: Setup, _ links: [String: Link]) -> Set<String> {
        var seen: [String: String] = [:]
        func identity(_ p: WgPeer) -> String { [wgHost(p), p.publicKey, sha(p.privateKey)].joined(separator: "|") }
        if let home = s.home.wg { seen[identity(home)] = "home" }
        var result: Set<String> = []
        let active = s.activeRoutes
        for r in active {
            guard case .wg(_, let p, _, _) = links[r.id] else { continue }
            // The same key on the same server by another path (Via or not) clashes too.
            let id = identity(p), key = wgKey(p, maxMtu: r.imported ? 1280 : 1420) + (r.via.map { "|via=\($0)" } ?? "")
            // The same key to the same exit server, straight and by the provider's multi-hop (another address, the same
            // server key): the server can't tell them apart, so they clash too. Two multi-hop paths to one exit (through
            // two entries) likewise: the later one gives way.
            if p.hopEntry != nil, active.enumerated().contains(where: { index, other in
                guard other.id != r.id, case .wg(_, let o, _, _) = links[other.id] else { return false }
                let before = active.firstIndex { $0.id == r.id }.map { index < $0 } ?? false
                return o.publicKey == p.publicKey && o.privateKey == p.privateKey && o.endpoint != p.endpoint && (o.hopEntry == nil || before)
            }) { result.insert(r.id); continue }
            if let old = seen[id] { if old != key { result.insert(r.id) } }
            else { seen[id] = key }
        }
        return result
    }

    /// True when every path `inner` matches is inside the bundle `outer` matches (and they differ).
    static func contains(_ outer: String, _ inner: String) -> Bool {
        let fold = outer.hasPrefix("(?i)")
        func bare(_ p: String) -> String {
            let s = p.hasPrefix("(?i)") ? String(p.dropFirst(4)) : p
            return fold ? s.lowercased() : s
        }
        // A bundle's pattern ends in an unescaped "/", where a path inside it has an escaped one.
        let o = bare(outer), i = bare(inner)
        return o.hasSuffix("/") && i.hasPrefix(o.dropLast() + "\\/")
    }

    /// Apps in [apps] the setup doesn't route (so on its default route) that sit inside the bundle of an app it routes
    /// elsewhere, Block aside (a blocked bundle refuses what is inside it first). They match the outer bundle's pattern
    /// too, so they get a rule of their own that keeps them on the default route, as the app list shows them.
    static func nestedDefaults(_ s: Setup, _ apps: [String: [String]]) -> [String] {
        let outer = s.apps.filter { $0.value != s.defaultRoute && $0.value != BLOCK }.keys.flatMap { apps[$0] ?? [] }
        guard !outer.isEmpty else { return [] }
        return apps.filter { s.apps[$0.key] == nil && $0.value.contains { p in outer.contains { contains($0, p) } } }.keys.sorted()
    }

    /// The process path pattern for an app bundle or a tool: everything inside the bundle (helpers, XPC services and
    /// nested apps are its own), or exactly that executable. On a volume that ignores case (the Mac's own, by default)
    /// "/applications/foo.APP" is the same app, and the engine sees the path as the program was opened: there the
    /// pattern ignores case too. On a case-sensitive volume two names differing in case are two apps, so it doesn't.
    static func pattern(forPath path: String) -> String { pattern(forPath: path, ignoringCase: volumeIgnoresCase(path)) }

    static func pattern(forPath path: String, ignoringCase: Bool) -> String {
        let escaped = NSRegularExpression.escapedPattern(for: path)
        let fold = ignoringCase ? "(?i)" : ""
        return path.lowercased().hasSuffix(".app") ? "\(fold)^\(escaped)/" : "\(fold)^\(escaped)$"
    }

    /// Whether the volume holding `path` (or its nearest existing folder) treats names differing only in case as one.
    /// Unknown is taken as yes, the Mac's default.
    static func volumeIgnoresCase(_ path: String) -> Bool {
        var url = URL(fileURLWithPath: path)
        while true {
            if let sensitive = try? url.resourceValues(forKeys: [.volumeSupportsCaseSensitiveNamesKey]).volumeSupportsCaseSensitiveNames {
                return !sensitive
            }
            let parent = url.deletingLastPathComponent()
            if parent.path == url.path { return true }
            url = parent
        }
    }
}
