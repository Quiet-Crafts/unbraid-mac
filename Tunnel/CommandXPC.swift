import Foundation
@preconcurrency import Libbox
import Synchronization

/// Serves the extension's mach service (NEMachServiceName) to unbraid itself only, checked by code signature, and, while
/// an engine runs, to the user whose app started it (see `Ownership`). Up from launch, tunnel running or not: launchd
/// starts the extension for it, so a configuration can be checked before a start.
/// The app links no engine: every command runs here, against the engine's own command server.
final class CommandXPC: NSObject, NSXPCListenerDelegate, @unchecked Sendable {
    private let listener = NSXPCListener(machServiceName: AppGroup.machService)

    override init() {
        super.init()
        listener.delegate = self
        listener.resume()
    }

    deinit { listener.invalidate() }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection c: NSXPCConnection) -> Bool {
        c.setCodeSigningRequirement(AppGroup.appRequirement)
        c.exportedInterface = CommandInterface.make()
        c.remoteObjectInterface = NSXPCInterface(with: EngineEventsProtocol.self)
        let session = CommandSession(events: c.remoteObjectProxy as? EngineEventsProtocol, uid: c.effectiveUserIdentifier)
        session.connection = c
        c.exportedObject = session
        // The app closing its end (or dying) stops what this connection started.
        c.invalidationHandler = { session.close() }
        c.interruptionHandler = { session.close() }
        c.resume()
        return true
    }
}

/// One app connection: the subscriptions and tests it started, closed with it.
private final class CommandSession: NSObject, CommandXPCProtocol, @unchecked Sendable {
    /// libbox calls block on IPC with the engine: never on XPC's queue, so a closing connection is always heard.
    private static let queue = DispatchQueue(label: "app.unbraid.commands", qos: .utility, attributes: .concurrent)
    /// Tailscale changes (exit node, logout) run one at a time, in the order they came, whichever connection sent them:
    /// one still waiting for the engine is never overtaken by a later one.
    private static let tailscale = DispatchQueue(label: "app.unbraid.tailscale", qos: .utility)
    private let lock = NSLock()
    private var events: EngineEventsProtocol?
    private var closers: [@Sendable () -> Void] = []
    private var closed = false
    /// Whether this connection has its closer for the Wi-Fi it vouches for. Under `lock`.
    private var vouched = false
    /// This connection's hold on the way in, if it opened one. Under `lock`.
    private var inboundHold: Inbound.Held.Hold?
    /// The send this connection asked for, and whether it has cancelled it: a Cancel reaches only its own send. Under `lock`.
    private var fileSend: (job: Taildrop.SendJob?, cancelled: Bool) = (nil, false)
    private enum PingState: Equatable { case unused, running(UUID), stopped }
    private var pingState = PingState.unused
    private var netbirdPinging = false
    private var netbirdSignIn: UUID?
    private let pingID = UUID()
    private let letOutID = UUID()
    /// Ended from here for a stale stream or a change that got no answer in time (see `change`).
    weak var connection: NSXPCConnection?
    /// The user whose app this is: the owner of what it stages, and the only one served while their engine runs.
    fileprivate let uid: uid_t
    /// Checked right before each use of the engine: the owner can change between calls.
    private var owns: Bool { Ownership.mayUse(uid, running: PacketTunnelProvider.owner) }

    init(events: EngineEventsProtocol?, uid: uid_t) {
        self.events = events
        self.uid = uid
    }

    /// Never from another engine, even if its owner is the same: a stale stream ends so the app can subscribe again.
    /// Every start and stop makes a new engine, so the owner checks below only back that up.
    @discardableResult
    func send(engine: Int, data: Bool = true, _ f: (EngineEventsProtocol) -> Void) -> Bool {
        let current = PacketTunnelProvider.subscription
        guard current.engine == engine else { end(); return false }
        switch current.owner {
        case uid?: break
        case nil: if data { return false }
        case _?: end(); return false
        }
        guard let e = lock.withLock({ closed ? nil : events }) else { return false }
        f(e)
        return true
    }

    /// Invalidation wakes the app's retry even when the old engine never sends another stream-end callback.
    func end() {
        close()
        connection?.invalidate()
    }

    /// Keeps `closer` for when the connection ends; false (and run now) if it already has.
    @discardableResult
    private func adopt(_ closer: @escaping @Sendable () -> Void) -> Bool {
        let kept = lock.withLock {
            if !closed { closers.append(closer) }
            return !closed
        }
        if !kept { Self.queue.async(execute: closer) }
        return kept
    }

    fileprivate var isOpen: Bool { lock.withLock { !closed } }

    func close() {
        let (all, ping, signIn) = lock.withLock {
            defer { closers = []; closed = true; events = nil; pingState = .stopped; netbirdSignIn = nil }
            if case .running = pingState { return (closers, true, netbirdSignIn) }
            return (closers, false, netbirdSignIn)
        }
        if ping { PacketTunnelProvider.pings.stop(pingID) }
        if let signIn { NetbirdHost.cancel(signIn) }
        // Callbacks only hand values over: closing a stream from inside one of its callbacks would wait for itself.
        for c in all { Self.queue.async(execute: c) }
    }

    func renewalCompatibility(_ nonce: String, version: Int, reply: @escaping (String?, Int) -> Void) {
        let (echo, agreedVersion) = RenewalCompatibility.response(to: nonce, version: version, sessionOpen: isOpen)
        reply(echo, agreedVersion)
    }

    func checkConfig(_ json: String, reply: @escaping (String?) -> Void) {
        nonisolated(unsafe) let reply = reply
        Self.queue.async {
            // The engine builds plugins and TLS clients while checking: only a config of the compiler's shape gets that far.
            guard let checked = try? ConfigVet.check(json) else { return reply("The configuration was refused") }
            reply(Self.engineCheck(checked))
        }
    }

    func stageConfig(_ json: String, search: String?, persist: Bool, setup: String, reply: @escaping ([String: String]) -> Void) {
        stage(json, back: nil, search: search, persist: persist, setup: setup, reply: reply)
    }

    func stageConfig(_ json: String, back: String, search: String?, persist: Bool, setup: String, reply: @escaping ([String: String]) -> Void) {
        stage(json, back: back, search: search, persist: persist, setup: setup, reply: reply)
    }

    private func stage(_ json: String, back: String?, search: String?, persist: Bool, setup: String, reply: @escaping ([String: String]) -> Void) {
        nonisolated(unsafe) let reply = reply
        let uid = self.uid, epoch = Staging.shared.epoch(for: uid)
        Self.queue.async {
            // Another user's running engine is theirs to change (checked again where the reload runs).
            guard Ownership.mayStage(uid, running: PacketTunnelProvider.owner) else { return reply(["error": Ownership.otherUser, "foreign": "1"]) }
            guard let checked = Self.check(json, search: search, reply) else { return }
            var without: String?
            if let back { without = Self.check(back, search: search, reply); if without == nil { return } }
            // Kept by the process, not this connection: the app closes it as soon as it has the token.
            guard let staged = try? Staging.shared.stage(checked, search: search, persist: persist, setup: SetupStamp.valid(setup) ? setup : nil, back: without, uid: uid, epoch: epoch) else {
                return reply(["error": "Could not stage the configuration"])
            }
            reply(["token": staged.token, "revision": staged.revision])
        }
    }

    func sealConfig(_ json: String, search: String?, setup: String, reply: @escaping ([String: String]) -> Void) {
        nonisolated(unsafe) let reply = reply
        let uid = self.uid, asked = (epoch: Staging.shared.epoch(for: uid), engine: PacketTunnelProvider.engine, seals: PacketTunnelProvider.sealCount)
        Self.queue.async {
            guard let checked = Self.check(json, search: search, reply) else { return }
            reply(PacketTunnelProvider.seal(checked, search: search, setup: SetupStamp.valid(setup) ? setup : nil, for: uid, asked: asked))
        }
    }

    func noteSetup(_ stamp: String, fallback: String, before deadline: UInt64, reply: @escaping ([String: String]) -> Void) {
        nonisolated(unsafe) let reply = reply
        let uid = self.uid
        Self.queue.async {
            guard SetupStamp.valid(stamp) else { return reply(["error": "The setup stamp was refused"]) }
            var kept = ""
            if !fallback.isEmpty {
                // Only what can use no account and lets traffic out as Direct does: anything else is no fallback.
                guard let checked = try? ConfigVet.check(fallback), ConfigVet.isFallback(checked, blocks: true) else {
                    return reply(["error": "The configuration was refused"])
                }
                kept = checked
            }
            reply(PacketTunnelProvider.noteSetup(stamp, fallback: kept, for: uid, before: deadline))
        }
    }

    func dropFallback(_ expected: String, reply: @escaping ([String: String]) -> Void) {
        nonisolated(unsafe) let reply = reply
        let uid = self.uid
        Self.queue.async { reply(["result": PacketTunnelProvider.dropFallback(uid, expected: expected)]) }
    }

    func sealFallback(_ json: String, before deadline: UInt64, reply: @escaping ([String: String]) -> Void) {
        nonisolated(unsafe) let reply = reply
        let uid = self.uid
        Self.queue.async {
            guard let checked = Self.check(json, search: "", reply) else { return }
            // Never anything that holds an account or reaches a server: this path needs no running engine of theirs.
            guard ConfigVet.isFallback(checked) else { return reply(["error": "The configuration was refused"]) }
            reply(PacketTunnelProvider.sealFallback(checked, for: uid, before: deadline))
        }
    }

    /// Checked before anything changes: a configuration the engine refuses never invalidates the sealed one. Nil once
    /// the refusal was replied.
    private static func check(_ json: String, search: String?, _ reply: ([String: String]) -> Void) -> String? {
        if let search, !search.isEmpty, !Staging.isSearchDomain(search) { reply(["error": "The search domain was refused"]); return nil }
        guard let checked = try? ConfigVet.check(json) else { reply(["error": "The configuration was refused"]); return nil }
        if let failure = engineCheck(checked) { reply(["error": failure]); return nil }
        return checked
    }

    private static func engineCheck(_ checked: String) -> String? {
        do {
            try EngineOutput().runConfiguration(checked, .configuration) { runtime in
                var error: NSError?
                LibboxCheckConfig(runtime, &error)
                if let error { throw error }
            }
            return nil
        } catch { return Redact.clean(error.localizedDescription) }
    }

    func revisions(reply: @escaping ([String: String]) -> Void) {
        nonisolated(unsafe) let reply = reply
        let uid = self.uid
        Self.queue.async { reply(PacketTunnelProvider.revisions(for: uid)) }
    }

    func installedSetup(reply: @escaping ([String: String]) -> Void) {
        nonisolated(unsafe) let reply = reply
        let uid = self.uid
        Self.queue.async { reply(PacketTunnelProvider.installedSetup(for: uid)) }
    }

    func ownership(reply: @escaping ([String: String]) -> Void) {
        // A lock read: Disconnect asks before stopping, and must not wait for a start or reload holding the engine.
        reply(Ownership.mayStage(uid, running: PacketTunnelProvider.owner) ? [:] : ["foreign": "1"])
    }

    func resetUnusedIdentity(_ engine: Int, account: String, before deadline: UInt64, reply: @escaping ([String: String]) -> Void) {
        nonisolated(unsafe) let reply = reply
        let uid = self.uid, epoch = Staging.shared.epoch(for: uid)
        Self.queue.async {
            let done = (account.isEmpty || ConfigVet.validAccount(account)) && PacketTunnelProvider.resetUnusedIdentity(uid, account: account, engine: engine, epoch: epoch, before: deadline)
            reply(["result": done ? "ok" : "refused"])
        }
    }

    func selectSharingAccount(_ account: String, reply: @escaping ([String: String]) -> Void) {
        guard account.isEmpty || ConfigVet.validAccount(account) else { return reply([:]) }
        nonisolated(unsafe) let reply = reply
        let uid = self.uid
        Self.queue.async {
            reply(["result": PacketTunnelProvider.selectSharingAccount(uid, account: account) ? "ok" : "failed"])
        }
    }

    func authorizeReset(_ account: String, reply: @escaping ([String: String]) -> Void) {
        guard account == "*" || account.isEmpty || ConfigVet.validAccount(account) else { return reply([:]) }
        nonisolated(unsafe) let reply = reply
        let uid = self.uid, epoch = Staging.shared.epoch(for: uid)
        Self.queue.async {
            // While another user's engine runs, this user's own identity is all a reset may remove: done here, without a
            // token in the pool or a message to their tunnel.
            switch Result(catching: { try PacketTunnelProvider.resetIdentity(uid, account: account == "*" ? nil : account) }) {
            case .success(true): return reply(["done": "1"])
            case .success(false): break
            case .failure: return reply([:])
            }
            // What it may remove is decided when it runs, against whoever owns the engine and the sealed copy then.
            guard let t = try? Staging.shared.stage(account, persist: false, uid: uid, epoch: epoch, for: .reset) else { return reply([:]) }
            reply(["token": t.token])
        }
    }

    func forgetSealed(_ expected: String, reply: @escaping ([String: String]) -> Void) {
        nonisolated(unsafe) let reply = reply
        let uid = self.uid
        Self.queue.async { reply(["result": PacketTunnelProvider.forget(uid, expected: expected)]) }
    }

    func subscribeStats(interval: Int64, logs: Bool, sites: [String], reply: @escaping (Bool) -> Void) {
        startStats(interval: interval, logs: logs, sites: sites, rules: .init(), reply: reply)
    }

    func subscribeStats(interval: Int64, logs: Bool, sites: [String], rules: Data, reply: @escaping (Bool) -> Void) {
        guard let policy = EngineWire.StatsRules.accepted(rules) else { return reply(false) }
        startStats(interval: interval, logs: logs, sites: sites, rules: policy, reply: reply)
    }

    private func startStats(interval: Int64, logs: Bool, sites: [String], rules: EngineWire.StatsRules,
                            reply: @escaping (Bool) -> Void) {
        nonisolated(unsafe) let reply = reply
        // The app's list is data: one that can't be a setup's websites is refused whole, not repaired.
        guard let sites = SiteMatch.accepted(sites) else { Log.error("stats: website list refused"); return reply(false) }
        let options = LibboxCommandClientOptions()
        options.addCommand(LibboxCommandStatus)
        options.addCommand(LibboxCommandConnections)
        options.statusInterval = min(max(interval, 1_000_000_000), 60_000_000_000)
        // Connect first, then hand over the cleanup: a close racing a queued connect would otherwise disconnect a client
        // that connect() then brings up for good, streaming into a closed session as root.
        Self.queue.async {
            let asked = PacketTunnelProvider.subscription
            guard asked.owner == self.uid, let output = PacketTunnelProvider.output(from: asked.engine) else { return reply(false) }
            #if DEBUG
            if logs, output.rawTextAllowed { options.addCommand(LibboxCommandLog) }
            #endif
            let relay = StatsRelay(self, engine: asked.engine, sites: sites, rules: rules, output: output)
            guard let client = LibboxNewCommandClient(relay, options) else { return reply(false) }
            let box = Unchecked(value: client)
            do { try box.value.connect() } catch { Log.error("stats: no engine connection"); return reply(false) }
            // connect() waits for a server: even if the owner came back, it must still be the same engine.
            guard PacketTunnelProvider.subscription == asked else { try? box.value.disconnect(); return reply(false) }
            reply(self.adopt { try? box.value.disconnect() })
        }
    }

    func subscribeTailscale(reply: @escaping (Bool) -> Void) {
        nonisolated(unsafe) let reply = reply
        Self.queue.async {
            // The client's cancellation first: a connection closed while the subscription is set up cancels that too.
            let asked = PacketTunnelProvider.subscription
            guard asked.owner == self.uid, let client = LibboxNewStandaloneCommandClient() else { return reply(false) }
            let c = Unchecked(value: client)
            guard self.adopt({ try? c.value.disconnect() }) else { return reply(false) }
            guard let watch = try? client.subscribeTailscaleStatus(TailscaleRelay(self, uid: self.uid, engine: asked.engine)) else {
                try? client.disconnect()
                return reply(false)
            }
            guard PacketTunnelProvider.subscription == asked else {
                _ = try? watch.close()
                try? client.disconnect()
                return reply(false)
            }
            let box = Unchecked(value: watch)
            reply(self.adopt { _ = try? box.value.close() })
        }
    }

    func startTailscalePing(_ peer: String, address: String, reply: @escaping (Bool) -> Void) {
        let answer = Once(reply)
        let asked = PacketTunnelProvider.subscription
        guard asked.owner == uid, !peer.isEmpty, peer.utf8.count <= 128, address.utf8.count <= 15
        else { return answer.finish(false) }
        let attempt = PingState.running(UUID())
        let queued = lock.withLock {
            guard !closed, pingState != .stopped else { return false }
            pingState = attempt
            PacketTunnelProvider.pings.start(pingID, engine: asked.engine, target: .init(peer: peer, address: address),
                isCurrent: { [weak self] in
                    guard let self, self.lock.withLock({ self.pingState == attempt }) else { return false }
                    return PacketTunnelProvider.canPing(asked.engine, for: self.uid)
                },
                open: { [weak self] target, mayOpen, receive in
                    guard let self else { return nil }
                    return PacketTunnelProvider.openPing(asked.engine, for: self.uid, target: target,
                                                         mayOpen: mayOpen, receive: receive)
                },
                event: { [weak self] value in
                    guard let self, let data = try? JSONEncoder().encode(value),
                          self.lock.withLock({ self.pingState == attempt }) else { return }
                    self.send(engine: asked.engine) { $0.tailscalePing?(data) }
                },
                accepted: { answer.finish($0) })
            return true
        }
        if !queued { answer.finish(false) }
    }

    func stopTailscalePing(reply: @escaping () -> Void) {
        let running = lock.withLock {
            defer { pingState = .stopped }
            if case .running = pingState { return true }
            return false
        }
        if running { PacketTunnelProvider.pings.stop(pingID) }
        reply()
    }

    func netbirdStatus(reply: @escaping (Data?) -> Void) {
        let asked = PacketTunnelProvider.subscription
        guard asked.owner == uid, isOpen else { return reply(nil) }
        nonisolated(unsafe) let reply = reply
        Self.queue.async {
            let status = PacketTunnelProvider.withNetbirdEngine(asked.engine, for: self.uid) {
                self.isOpen ? Data(LibboxNetbirdStatus().utf8) : nil
            }
            reply(status)
        }
    }

    func netbirdPing(_ address: String, timeoutMs: Int32, reply: @escaping (NSNumber?) -> Void) {
        let asked = PacketTunnelProvider.subscription
        guard asked.owner == uid, NetbirdRequest.canPing(address, timeoutMs: timeoutMs) else { return reply(nil) }
        let deadline = DispatchTime.now().uptimeNanoseconds + UInt64(timeoutMs) * 1_000_000
        guard lock.withLock({
            guard !closed, !netbirdPinging else { return false }
            netbirdPinging = true
            return true
        }) else { return reply(nil) }
        nonisolated(unsafe) let reply = reply
        Self.queue.async {
            let ms = PacketTunnelProvider.withNetbirdEngine(asked.engine, for: self.uid) {
                let now = DispatchTime.now().uptimeNanoseconds
                guard self.isOpen, now < deadline else { return nil as NSNumber? }
                return NetbirdHost.ping(address, timeoutMs: Int32((deadline - now + 999_999) / 1_000_000))
            }
            self.lock.withLock { self.netbirdPinging = false }
            reply(self.isOpen ? ms : nil)
        }
    }

    // Account requests use the supplied key and need no engine. A running engine still reserves these calls for its user.
    private var mayManageNetbird: Bool { Ownership.mayStage(uid, running: PacketTunnelProvider.owner) }

    func startNetbirdSignIn(_ url: String, privateKey: String, hostname: String, reply: @escaping (Bool) -> Void) {
        guard mayManageNetbird, let server = NetbirdRequest.server(url), NetbirdRequest.validKey(privateKey) else { return reply(false) }
        let id = UUID()
        let attempt = lock.withLock {
            guard !closed, netbirdSignIn == nil, events != nil,
                  let attempt = NetbirdHost.begin(id, page: { [weak self] in self?.sendNetbirdSignIn($0, id: id) })
            else { return nil as NetbirdHost.SignIn? }
            netbirdSignIn = id
            return attempt
        }
        guard let attempt else { return reply(false) }
        reply(true)
        Self.queue.async {
            let result = attempt.run(server, key: privateKey, hostname: hostname) {
                self.mayManageNetbird && self.lock.withLock { self.netbirdSignIn == id }
            }
            self.sendNetbirdSignIn(result, id: id, finished: true)
        }
    }

    private func sendNetbirdSignIn(_ event: NetbirdSignInWire, id: UUID, finished: Bool = false) {
        guard let data = try? JSONEncoder().encode(event) else { return }
        lock.withLock {
            guard netbirdSignIn == id else { return }
            if finished { netbirdSignIn = nil }
            if mayManageNetbird { events?.netbirdSignIn?(data) }
        }
    }

    func cancelNetbirdSignIn(reply: @escaping () -> Void) {
        let id = lock.withLock { defer { netbirdSignIn = nil }; return netbirdSignIn }
        if let id { NetbirdHost.cancel(id) }
        reply()
    }

    func netbirdSignOut(_ url: String, privateKey: String, reply: @escaping (Bool) -> Void) {
        guard mayManageNetbird, isOpen, let server = NetbirdRequest.server(url), NetbirdRequest.validKey(privateKey) else { return reply(false) }
        let answer = Once(reply)
        Self.queue.async {
            guard self.mayManageNetbird, self.isOpen else { return answer.finish(false) }
            let signedOut = NetbirdHost.signOut(server, key: privateKey)
            answer.finish(signedOut && self.mayManageNetbird && self.isOpen)
        }
    }

    func stunTest(_ server: String, outboundTag: String, reply: @escaping (Bool) -> Void) {
        let answer = Once(reply)
        Self.queue.async {
            // As for statistics: the answer counts only if it came from the very engine that was theirs when asked.
            let asked = PacketTunnelProvider.subscription
            guard asked.owner == self.uid, let client = LibboxNewStandaloneCommandClient() else { return answer.finish(false) }
            guard let session = try? client.startSTUNTest(
                server, outboundTag: outboundTag, handler: STUNRelay(answer, still: { PacketTunnelProvider.subscription == asked })) else {
                try? client.disconnect()
                return answer.finish(false)
            }
            // The client holds its engine context until it is disconnected: it goes with the session.
            let box = Unchecked(value: (session, client))
            self.adopt { _ = try? box.value.0.close(); try? box.value.1.disconnect() }
        }
    }

    func inbound(reply: @escaping ([String: String]) -> Void) {
        nonisolated(unsafe) let reply = reply
        let uid = self.uid
        Self.queue.async {
            let record = InboundHost.record(uid)
            var out = ["on": record == nil ? "0" : "1"]
            out["address"] = record?.address
            reply(out)
        }
    }

    /// Off runs here, on XPC's queue: it waits behind nothing.
    func setInbound(_ on: Bool, at: UInt64, reply: @escaping ([String: String]) -> Void) {
        let done = on ? InboundHost.turnOn(uid, at: at) : InboundHost.turnOff(uid, at: at)
        reply(["result": done ? "ok" : "failed"])
        TailscaleWatch.refresh()
    }

    func openInbound(_ request: Data, reply: @escaping (Bool) -> Void) {
        nonisolated(unsafe) let reply = reply
        let uid = self.uid
        Self.queue.async {
            guard self.isOpen, let asked = try? JSONDecoder().decode(Inbound.Open.self, from: request),
                  let hold = PacketTunnelProvider.openInbound(asked, for: uid) else { return reply(false) }
            self.lock.withLock { self.inboundHold = hold }
            // Closed with this connection; at once if it ended meanwhile.
            self.adopt { PacketTunnelProvider.inboundSessionEnded(hold) }
            reply(true)
        }
    }

    func letOut(reply: @escaping (Bool) -> Void) {
        nonisolated(unsafe) let reply = reply
        let uid = self.uid, id = letOutID
        Self.queue.async {
            guard self.isOpen, PacketTunnelProvider.letOut(id, for: uid) else { return reply(false) }
            // Ends with this connection; at once if it ended meanwhile.
            self.adopt { PacketTunnelProvider.letOutEnds(id) }
            reply(true)
        }
    }

    func quitInbound(reply: @escaping () -> Void) {
        if let hold = lock.withLock({ inboundHold }) { InboundHost.quits(hold) }
        reply()
    }

    /// Logging out asks the control server, which can take long: it isn't held against stops (Disconnect would wait for
    /// it), so the engine is checked just before, and no start creates another engine's server until it is answered. One
    /// the engine hasn't answered within 8 seconds is cancelled, so it ends before a start waiting for it gives up (10
    /// seconds) and doesn't keep an engine being stopped waiting as long; the app then gets no answer, as it may still
    /// have been made in part.
    func files(reply: @escaping ([String: String]) -> Void) {
        nonisolated(unsafe) let reply = reply
        let uid = self.uid
        Self.queue.async { reply(["on": TaildropHost.choices.isOn(uid) ? "1" : "0"]) }
    }

    /// Off runs here, on XPC's queue: it waits behind nothing.
    func setFiles(_ on: Bool, at: UInt64, reply: @escaping ([String: String]) -> Void) {
        let done = on ? TaildropHost.turnOn(uid, at: at) : TaildropHost.turnOff(uid, at: at)
        reply(["result": done ? "ok" : "failed"])
        TailscaleWatch.refresh()
    }

    func nextFile(_ skip: [String], reply: @escaping (FileHandle?, [String: String]) -> Void) {
        nonisolated(unsafe) let reply = reply
        let uid = self.uid
        Self.queue.async {
            let (file, info) = TaildropHost.next(uid, skip: Set(skip.prefix(256)))
            reply(file, info)
        }
    }

    func fileSaved(_ id: String, reply: @escaping (Bool) -> Void) {
        nonisolated(unsafe) let reply = reply
        let uid = self.uid
        Self.queue.async { reply(TaildropHost.saved(uid, id: id)) }
    }

    func exitNode(reply: @escaping ([String: String]) -> Void) {
        nonisolated(unsafe) let reply = reply
        let uid = self.uid
        Self.queue.async { reply(["on": ExitNodeHost.choices.isOn(uid) ? "1" : "0"]) }
    }

    func serveList(_ account: String, reply: @escaping ([String: String]) -> Void) {
        nonisolated(unsafe) let reply = reply
        let uid = self.uid
        Self.queue.async { reply(ServeHost.rows(uid, account: account)) }
    }

    func serveCheck(_ account: String, target: Int, reply: @escaping ([String: String]) -> Void) {
        nonisolated(unsafe) let reply = reply
        let uid = self.uid
        Self.queue.async { reply(ServeHost.encoded(ServeHost.check(uid, account: account, target: target))) }
    }

    func serveAdd(_ account: String, target: Int, web: Bool, shown: String, at: UInt64, reply: @escaping ([String: String]) -> Void) {
        let done = PacketTunnelProvider.editServe(uid) {
            ServeHost.add(uid, account: account, target: target, web: web, shown: shown, at: at)
        }
        reply(["result": done ? "ok" : "failed"])
    }

    func serveChange(_ account: String, entry: Data, action: String, at: UInt64, reply: @escaping ([String: String]) -> Void) {
        let done = PacketTunnelProvider.editServe(uid) {
            ServeHost.change(uid, account: account, entry: entry, action: action, at: at)
        }
        reply(["result": done ? "ok" : "failed"])
    }

    func localNetworks(reply: @escaping ([String: String]) -> Void) {
        nonisolated(unsafe) let reply = reply
        let uid = self.uid
        Self.queue.async { reply(NetworksHost.rows(uid)) }
    }

    func setLocalNetworks(_ networks: [String: String], at: UInt64, reply: @escaping ([String: String]) -> Void) {
        let done = networks.isEmpty ? NetworksHost.turnOff(uid, at: at) : NetworksHost.set(uid, networks, at: at)
        reply(["result": done ? "ok" : "failed"])
        TailscaleWatch.refresh()
    }

    /// Off runs here, on XPC's queue: it waits behind nothing.
    func setExitNode(_ on: Bool, at: UInt64, reply: @escaping ([String: String]) -> Void) {
        let done = on ? ExitNodeHost.turnOn(uid, at: at) : ExitNodeHost.turnOff(uid, at: at)
        reply(["result": done ? "ok" : "failed"])
        TailscaleWatch.refresh()
    }

    func sendFiles(_ files: [FileHandle], names: [String], sizes: [Int64], peer: String, reply: @escaping (String) -> Void) {
        nonisolated(unsafe) let reply = reply
        let uid = self.uid
        guard files.count == names.count, files.count == sizes.count, peer.utf8.count <= 128 else {
            return reply(Taildrop.SendRefusal.badFiles.rawValue)
        }
        let chosen = zip(files, zip(names, sizes)).map { Taildrop.SendFile(handle: $0, name: $1.0, size: $1.1) }
        let report: @Sendable (Taildrop.SendState) -> Void = { [weak self] state in
            guard let data = try? JSONEncoder().encode(state) else { return }
            self?.tell { $0.fileSend?(data) }
        }
        Self.queue.async {
            switch TaildropHost.send(uid, peer: peer, files: chosen, report: report) {
            case .failure(let why): reply(why.rawValue)
            case .success(let job):
                // A connection already closed cancels it before it starts; it still runs, to close its files.
                let asked = self.lock.withLock { self.fileSend.job = job; return self.fileSend.cancelled }
                if !self.adopt({ job.cancel() }) || asked { job.cancel() }
                reply("ok")
                job.start()
            }
        }
    }

    /// The end of a send is told even when the engine it ran through is gone: it is this user's own.
    private func tell(_ f: (EngineEventsProtocol) -> Void) {
        if let e = lock.withLock({ closed ? nil : events }) { f(e) }
    }

    func cancelFileSend(reply: @escaping (Bool) -> Void) {
        lock.withLock { fileSend.cancelled = true; return fileSend.job }?.cancel()
        reply(true)
    }

    func releaseMemory(reply: @escaping (Bool) -> Void) {
        let answer = Once(reply)
        guard owns else { return answer.finish(false) }
        Self.queue.async { LibboxReleaseMemory(); answer.finish(true) }
    }

    func tailscaleLogout(_ endpointTag: String, reply: @escaping (Bool) -> Void) {
        change(reply) { engine, client in
            PacketTunnelProvider.loggingOut {
                guard PacketTunnelProvider.engine == engine && self.owns else { return false }
                // The node goes, and what was saved for it with it.
                // The record first, so an opening beside this finds none or is shut by the close.
                InboundHost.remove(self.uid)
                InboundHost.close()
                TaildropHost.turnOff(self.uid)
                ExitNodeHost.turnOff(self.uid)
                NetworksHost.turnOff(self.uid)
                ServeHost.turnOff(self.uid)
                let box = Unchecked(value: client)
                return Deadline.run(8, cancel: { try? box.value.disconnect() }) { (try? client.tailscaleLogout(endpointTag)) != nil }
            }
        }
    }

    /// The exit node is the engine's own setting, changed at once: made with engine work held, so it reaches exactly the
    /// engine it was asked of.
    func wifiEpoch(reply: @escaping (Int) -> Void) {
        reply(owns ? PacketTunnelProvider.wifiTrust.epoch : 0)
    }

    func vouchWifi(_ epoch: Int, home: String, interface: String, trusted: Bool, reply: @escaping (Bool) -> Void) {
        guard owns else { return reply(false) }
        let holds = PacketTunnelProvider.wifiTrust.vouch(epoch: epoch, home: home, interface: interface, trusted: trusted, by: pingID)
        // The app gone (quit, crashed, or this connection closed) takes its word back: one closer for the connection.
        let app = pingID
        if lock.withLock({ defer { vouched = true }; return !vouched }) {
            adopt { PacketTunnelProvider.wifiTrust.gone(app) }
        } else if !isOpen {
            PacketTunnelProvider.wifiTrust.gone(app)
        }
        let uid = self.uid
        nonisolated(unsafe) let reply = reply
        Self.queue.async { reply(holds && PacketTunnelProvider.goesByWifi(for: uid)) }
    }

    func setTailscaleExitNode(_ endpointTag: String, stableID: String, reply: @escaping (Bool) -> Void) {
        let uid = self.uid
        change(reply) { engine, client in
            PacketTunnelProvider.whileRunning(engine, for: uid) {
                // The connection may have closed while engine work held this up.
                guard self.isOpen else { return false }
                // A stop waits for engine work: an engine that doesn't answer in time is cut off, and the app is given no
                // answer (it stopped waiting long before), as the change may still be made after that.
                let box = Unchecked(value: client)
                return Deadline.run(5, cancel: { try? box.value.disconnect() }) {
                    (try? client.setTailscaleExitNode(endpointTag, stableID: stableID)) != nil
                }
            }
        }
    }

    /// One Tailscale change, in turn (see `tailscale`), for the engine that ran when it was asked (`PacketTunnelProvider.engine`
    /// then), and only while that connection is open. Not cancelled once sent: the engine finishes a change even for a
    /// caller that left, so only waiting for its answer keeps the next one from landing first; only one that holds engine
    /// work or a logout too long is cut off, and its app then gets no answer. An app that gave up waiting reads the status instead.
    private func change(_ reply: @escaping (Bool) -> Void, _ f: @escaping @Sendable (Int, LibboxCommandClient) -> Bool?) {
        nonisolated(unsafe) let reply = reply
        let engine = PacketTunnelProvider.engine
        Self.tailscale.async {
            guard self.isOpen, let client = LibboxNewStandaloneCommandClient() else { return reply(false) }
            defer { try? client.disconnect() }
            if let answer = f(engine, client) { return reply(answer) }
            // Cut off: the app gets no answer (nil), never a refusal, as the change may still be made. The connection is
            // ended first, so the reply every call is owed goes nowhere.
            self.connection?.invalidate()
            reply(false)
        }
    }
}

/// An XPC reply block may run only once: the first answer wins.
private final class Once: @unchecked Sendable {
    private let lock = NSLock()
    private var reply: ((Bool) -> Void)?
    init(_ reply: @escaping (Bool) -> Void) { self.reply = reply }
    func finish(_ v: Bool) { lock.withLock { defer { reply = nil }; return reply }?(v) }
}

/// Engine values aren't Sendable; each is used by one closure at a time.
private struct Unchecked<T>: @unchecked Sendable { let value: T }

/// gomobile calls back on its own threads: copy the values out and send them on.
private final class StatsRelay: NSObject, LibboxCommandClientHandlerProtocol, @unchecked Sendable {
    private weak var session: CommandSession?
    private let engine: Int
    /// The websites whose traffic statistics count apart (see `subscribeStats`).
    private let sites: Set<String>
    private let rules: EngineWire.StatsRules
    private let output: EngineOutput

    init(_ session: CommandSession, engine: Int, sites: [String], rules: EngineWire.StatsRules, output: EngineOutput) {
        self.session = session; self.engine = engine; self.sites = Set(sites); self.rules = rules; self.output = output
    }

    func write(_ events: LibboxConnectionEvents?) {
        guard let events, let it = events.iterator() else { return }
        var list: [EngineWire.Event] = []
        while it.hasNext() {
            guard let e = it.next() else { continue }
            let kind: EngineWire.Event.Kind
            switch Int64(e.type) {
            case LibboxConnectionEventNew: kind = .new
            case LibboxConnectionEventUpdate: kind = .update
            case LibboxConnectionEventClosed: kind = .closed
            default: continue
            }
            let connection = e.connection.map { c in
                // The connection's name stays here. Only a configured DNS ending or website can leave with Stats.
                let match = rules.attribution(domain: c.domain, destination: c.destination, sites: sites, own: c.inbound == "probe")
                var trace: String?
                #if DEBUG
                if kind == .new, match.rule == nil { trace = output.trace("\(c.network) \(c.destination) \(c.domain) rule=\(c.rule) out=\(c.outbound)") }
                #endif
                return EngineWire.Connection(up: c.uplinkTotal, down: c.downlinkTotal, path: c.processInfo?.processPath ?? "",
                                             chain: Self.strings(c.chain()), inbound: c.inbound, createdAt: c.createdAt,
                                             closedAt: c.closedAt, site: match.site, dnsRule: match.rule,
                                             byAddress: c.rule.hasPrefix("ip_cidr") || c.inbound != "probe"
                                                 && rules.tailnetOverlap(rule: c.rule, host: SiteMatch.name(domain: c.domain, destination: c.destination)) ? true : nil,
                                             user: c.inbound == "probe" ? c.user : nil, trace: trace)
            }
            list.append(EngineWire.Event(kind: kind, id: e.id_, deltaUp: e.uplinkDelta, deltaDown: e.downlinkDelta, connection: connection))
        }
        guard let data = try? JSONEncoder().encode(EngineWire.Events(reset: events.reset, list: list)) else { return }
        session?.send(engine: engine) { $0.connectionEvents(data) }
    }

    func writeStatus(_ message: LibboxStatusMessage?) { session?.send(engine: engine) { $0.status() } }
    func disconnected(_ message: String?) { session?.send(engine: engine, data: false) { $0.lost() } }
    func connected() {}
    func clearLogs() {}
    func initializeClashMode(_ modeList: (any LibboxStringIteratorProtocol)?, currentMode: String?) {}
    func setDefaultLogLevel(_ level: Int32) {}
    func updateClashMode(_ newMode: String?) {}
    func writeGroups(_ message: (any LibboxOutboundGroupIteratorProtocol)?) {}
    func writeLogs(_ messageList: (any LibboxLogIteratorProtocol)?) {
        #if DEBUG
        guard output.rawTextAllowed else { return }
        var lines: [String] = []
        while let it = messageList, it.hasNext() { if let e = it.next() { lines.append("log \(e.level) \(e.message)") } }
        if !lines.isEmpty, output.rawTextAllowed { session?.send(engine: engine) { $0.logs(lines) } }
        #endif
    }
    func writeOutbounds(_ message: (any LibboxOutboundGroupItemIteratorProtocol)?) {}

    private static func strings(_ s: (any LibboxStringIteratorProtocol)?) -> [String] {
        var out: [String] = []
        while let s, s.hasNext() { out.append(s.next()) }
        return out
    }
}

/// Sends Tailscale status again when only the sealed identity changed: the engine's own updates follow its events, and
/// sealing the state isn't one.
enum TailscaleWatch {
    private struct Weak: @unchecked Sendable { weak var relay: TailscaleRelay? }
    private static let relays = Mutex<[ObjectIdentifier: Weak]>([:])

    fileprivate static func add(_ r: TailscaleRelay) { relays.withLock { $0 = $0.filter { $0.value.relay != nil }; $0[ObjectIdentifier(r)] = Weak(relay: r) } }

    /// Asynchronous: called from under the platform's locks and engine work.
    static func refresh() {
        DispatchQueue.global(qos: .utility).async {
            for r in relays.withLock({ $0.values.compactMap(\.relay) }) { r.resend() }
        }
    }
}

/// Reads each peer once on libbox's thread. The exit options and the private directory have separate updates.
fileprivate final class TailscaleRelay: NSObject, LibboxTailscaleStatusHandlerProtocol, @unchecked Sendable {
    private weak var session: CommandSession?
    private let uid: uid_t
    private let engine: Int
    /// The last update sent: the engine pushes on every peer counter change, the app needs only what it shows. `base`:
    /// the last status without the identity and the node it was for, to send again when only the
    /// identity changes. One send at a time, so an update read before the identity changed can't follow the one after.
    private let lock = NSLock()
    private var last: Data?
    private var base: (status: EngineWire.Tailscale, node: String)?
    private var feed = EngineWire.DeviceFeed()
    private let dns = PacketTunnelProvider.makeTailscaleDNSRead()
    init(_ session: CommandSession, uid: uid_t, engine: Int) {
        self.session = session
        self.uid = uid
        self.engine = engine
        super.init()
        TailscaleWatch.add(self)
    }

    func resend() {
        lock.withLock {
            guard isCurrent() else { return }
            sendStatus()
        }
    }

    private func clear() {
        dns.cancel()
        base = nil; last = nil
        feed = EngineWire.DeviceFeed()
    }

    /// Under `lock`, before accepting or repeating any status. A stopped or replaced engine leaves nothing to resend.
    private func isCurrent() -> Bool {
        guard PacketTunnelProvider.subscription == (uid, engine) else {
            clear()
            session?.end()
            return false
        }
        return true
    }

    /// The identity only with status of the engine that read or sealed it, once that engine runs (not halfway through
    /// its start or reload), and for the node it runs as: the sealed state can lag behind it.
    @discardableResult
    private func sendStatus() -> Bool {
        guard let b = base else { return false }
        var update = b.status
        update.sealed = PacketTunnelProvider.runningEngine == engine ? Platform.sealedIdentity(for: uid, engine: engine, node: b.node) : nil
        if let sealed = update.sealed, let node = InboundHost.node(uid, engine: engine) { InboundHost.noting(node, identity: sealed.id) }
        if let sealed = update.sealed { TaildropHost.noting(uid, identity: sealed.id) }
        if let sealed = update.sealed { ExitNodeHost.noting(uid, identity: sealed.id) }
        if let sealed = update.sealed { NetworksHost.noting(uid, identity: sealed.id) }
        if let sealed = update.sealed { ServeHost.noting(uid, identity: sealed.id) }
        update.networks = NetworksHost.states(uid)
        update.filesOn = TaildropHost.choices.isOn(uid)
        update.exitNodeOn = ExitNodeHost.choices.isOn(uid)
        let record = InboundHost.record(uid)
        update.inboundOn = record != nil
        update.inboundAddress = record?.address
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        guard let data = try? encoder.encode(update) else { return false }
        let changed = data != last
        if changed {
            guard session?.send(engine: engine, { $0.tailscale(data) }) == true else { clear(); return false }
            last = data
        }
        // Read only when the status changed: fewer uncancellable native reads. (The 16 Dec 20-second stop hang was a start
        // blocked on macOS's settings completion, `CompletionWait`, not this read.) Limit: an admin's DNS
        // change with no visible status change waits for the next one.
        guard changed else { return true }
        dns.submit(update.backendState, prepare: { [weak session, engine] in
            guard session?.isOpen == true else { return nil }
            return PacketTunnelProvider.prepareTailscaleDNSRead(from: engine)
        }, deliver: { [weak self] report, current in
            self?.sendDNS(report, current: current)
        })
        return true
    }

    private func sendDNS(_ report: String?, current: () -> Bool) {
        guard PacketTunnelProvider.hasTailscaleDNSServer(for: engine),
              let data = try? JSONEncoder().encode(EngineWire.TailscaleDNS(report: report)) else { return }
        lock.withLock {
            guard current() else { return }
            session?.send(engine: engine, { $0.tailscale(data) })
        }
    }

    private func sendDevices(_ devices: EngineWire.Devices?) {
        guard let data = feed.update(devices) else { return }
        if session?.send(engine: engine, { $0.tailscale(data) }) != true { clear() }
    }

    func onError(_: String?) {
        lock.lock()
        defer { lock.unlock() }
        guard isCurrent() else { return }
        clear()
        Log.error("Tailscale status unavailable")
        session?.send(engine: engine, data: false) { $0.lost() }
    }

    private static func peer(_ p: LibboxTailscalePeer) -> EngineWire.DevicePeer {
        var addresses: [String] = []
        if let ips = p.tailscaleIPs() { while ips.hasNext() { addresses.append(ips.next()) } }
        return .init(id: p.stableID, host: p.hostName, dns: p.dnsName, os: p.os, ips: addresses, online: p.online,
                     lastSeen: p.lastSeen, exitOption: p.exitNodeOption, exit: p.exitNode, sharee: p.shareeNode,
                     canReceiveFiles: p.canReceiveFiles, keyExpiry: p.keyExpiry, expired: p.expired)
    }

    func onStatusUpdate(_ status: LibboxTailscaleStatusUpdate?) {
        // Include conversion in the lock so an older, larger directory cannot follow a later clear.
        lock.lock()
        defer { lock.unlock() }
        guard isCurrent() else { return }
        guard let endpoints = status?.endpoints(), endpoints.hasNext(), let ep = endpoints.next() else {
            dns.cancel()
            base = nil; last = nil
            sendDevices(nil)
            return
        }
        if let transition = Log.tailscaleBackendTransition(from: base?.status.backendState, to: ep.backendState) {
            Log.info("tailscale: backend state", facts: transition)
        }
        var login: String?
        var groups: [EngineWire.DeviceGroup] = []
        if let owners = ep.userGroups() {
            while owners.hasNext() {
                guard let owner = owners.next() else { continue }
                if ep.selfUserID != 0, owner.userID == ep.selfUserID { login = owner.loginName }
                guard let peers = owner.peers() else { continue }
                var members: [EngineWire.DevicePeer] = []
                while peers.hasNext() {
                    if let p = peers.next() { members.append(Self.peer(p)) }
                }
                groups.append(.init(login: owner.loginName, display: owner.displayName, peers: members))
            }
        }
        let snapshot = EngineWire.DeviceSnapshot(state: ep.backendState, me: ep.self_.map(Self.peer), groups: groups, network: ep.networkName, login: login)
        let exit = ep.exitNode?.stableID ?? ""
        let status = EngineWire.Tailscale(authURL: ep.authURL.isEmpty ? nil : ep.authURL, backendState: ep.backendState, suffix: ep.magicDNSSuffix,
                                          nodes: snapshot.nodes, exitNode: exit.isEmpty ? nil : exit,
                                          canShareFiles: ep.backendState == "Running" ? ep.canShareFiles : nil,
                                          exitNodeApproved: ep.backendState == "Running" ? snapshot.me?.exitOption : nil)
        InboundHost.report(snapshot.me.map { InboundHost.Node(uid: uid, engine: engine, stableID: $0.id, userID: ep.selfUserID, addresses: $0.ips) })
        var told = status
        told.inbound = ep.inbound == 0 ? nil : Int(ep.inbound)
        base = (told, snapshot.me?.id ?? "")
        if sendStatus() { sendDevices(snapshot.devices) }
    }
}

/// The NAT-type phases after the external address aren't needed.
private final class STUNRelay: NSObject, LibboxSTUNTestHandlerProtocol, @unchecked Sendable {
    private let answer: Once
    /// Whether the engine and its owner are still those the test was asked of.
    private let still: @Sendable () -> Bool
    init(_ answer: Once, still: @escaping @Sendable () -> Bool) { self.answer = answer; self.still = still }

    func onProgress(_ progress: LibboxSTUNTestProgress?) { if let p = progress, !p.externalAddr.isEmpty { answer.finish(still()) } }
    func onResult(_ result: LibboxSTUNTestResult?) { answer.finish(still()) }
    func onError(_ message: String?) { answer.finish(false) }
}
