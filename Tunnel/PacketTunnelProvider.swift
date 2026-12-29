import Foundation
@preconcurrency import Libbox
import NetworkExtension
import Synchronization

/// The engine host. It runs sing-box with the config the app compiled and nothing else: link picking, health checks
/// and stats live in the app. It keeps the last good config sealed, so Connect On Demand can start it without the app.
final class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    /// This provider's own stop, asked for since its latest start (`stopTunnel`, on NetworkExtension's queue): its start's
    /// settings wait gives way at once, even one that begins after the stop (16 Dec live: a stop 41 ms after a start).
    /// Per provider: an older provider's stop must not abort a newer one's start or later reloads.
    let stopAsked = Mutex(false)
    /// This provider's settings wait in progress (`Platform.wait`).
    let settingsWait = Mutex<CompletionWait?>(nil)
    private var serverStartFailed = false
    private var server: LibboxCommandServer?
    private var platform: Platform?
    nonisolated(unsafe) private static var ready = false
    /// Root's container inside the sandbox; only root can read it.
    private static let home = FileManager.default.homeDirectoryForCurrentUser
    private var fakeBlock: Int?
    /// The block of the engine that last ran: programs may hold its addresses. `fakeBlock` is ahead of it while a move
    /// to the next block has not started an engine yet.
    private var held: Int?
    /// The engine's last start refused its cache file as damaged (`FakePool.refusedCache`).
    private var refused = false
    /// The checked configuration the engine runs and its search domain (as staged or sealed), for a move to the next
    /// block of stand-in addresses (`rotate`).
    private var current: (config: String, search: String?)?
    /// Native success can precede a usable run. Keep the committed stamp on this provider, on `work` only.
    private var installedStamp: InstallStamp?
    nonisolated(unsafe) private static let installStamps = InstallStampRecorder()

    private struct InstallService: InstallStampService {
        let server: LibboxCommandServer

        func startOrReload(_ config: String) throws {
            try server.startOrReloadService(config, options: LibboxOverrideOptions())
        }

        func stop() throws {
            try server.closeService()
        }
    }

    /// Asks the engine how many stand-in addresses are left (`checkPool`), on `work`, while it runs.
    private var pool: DispatchSourceTimer?
    /// Logged once a block: it ran out before the next move was due.
    private var exhausted = false
    /// A move to the next block whose reload failed, by the count of the engine it replaced: the engine is down and
    /// nobody else brings it back, so `checkPool` tries again. Cleared by any successful reload, by a reload the app
    /// asks for (a failed one is the app's to handle), and by a stop.
    private var failedRotation: Int?
    /// When the engine last took a new block of stand-in addresses (a start or a move), on `work` only.
    nonisolated(unsafe) private static var blockChanged: ContinuousClock.Instant?
    static let vault = Sealed(dir: home.appending(path: "Sealed"), account: "tunnel")
    private static let invalidConfig = home.appending(path: "config.invalid")
    /// Where sing-box's own Taildrop receiver kept files from tailnet peers, before the engine patch removed it.
    private static let taildrop = home.appending(path: "Working/Taildrop")
    /// Where [uid]'s engine keeps the files it took (`ConfigVet.owned`), inside its working folder.
    static func inbox(_ uid: uid_t) -> URL { home.appending(path: "Working").appending(path: Taildrop.directory(uid)) }
    /// The users who have an inbox folder.
    static func inboxes() -> [uid_t] {
        let names = (try? FileManager.default.contentsOfDirectory(atPath: home.appending(path: "Working").path)) ?? []
        return names.compactMap { name in
            uid_t(name.dropFirst("taildrop-".count)).flatMap { Taildrop.directory($0) == name ? $0 : nil }
        }
    }
    /// Every start and reload takes only what this user still shares.
    private static func forOwner(_ checked: String, _ owner: uid_t) throws -> String {
        let allowed = try ConfigVet.tailscaleAccount(checked).map { prepareSharing(owner, account: $0) } ?? true
        let files = try ConfigVet.taildrop(checked, allowed: allowed && TaildropHost.choices.isOn(owner))
        let exit = try ConfigVet.exitNode(files, allowed: allowed && ExitNodeHost.choices.isOn(owner))
        let networks = try ConfigVet.sharedNetworks(exit, allowed: allowed ? NetworksHost.allowed(owner) : [])
        return try ConfigVet.inbound(ConfigVet.owned(networks, by: owner), node: allowed ? InboundHost.record(owner)?.address : nil)
    }

    /// The choice came on: the gate opens if the running engine asks to receive.
    static func armFiles() { work.async { TaildropHost.arm(owner: owner, engine: runningEngine) } }
    /// The exit node choice came on: the gate opens if the running engine offers this Mac.
    static func armExitNode() { work.async { ExitNodeHost.arm(owner: owner, engine: runningEngine) } }
    static func serveStatus(_ uid: uid_t, account: String) -> String? {
        work.sync {
            guard owner == uid, runningEngine != nil, live?.platform?.account == account else { return nil }
            var error: NSError?
            let status = live?.server?.tailnetServeStatus(&error)
            return error == nil ? status : nil
        }
    }

    /// Account selection and changes to the list must take effect in the same order.
    static func editServe(_ uid: uid_t, _ edit: () -> Bool) -> Bool {
        work.sync {
            let saved = edit()
            if saved, owner == uid { ServeHost.arm(owner: uid, engine: runningEngine) }
            return saved
        }
    }

    static func armNetworks() { work.async { NetworksHost.arm(owner: owner, engine: runningEngine) } }
    /// The user whose app started the engine, and the revision of the configuration it runs (nil while a reload is
    /// under way or after one failed: the engine closes the old service first); nil while stopped. With it, under the same
    /// lock so the two are read as one, the count of engine starts, reloads and stops: a Tailscale change asked of one
    /// engine is never made to the next.
    private static let running = Mutex<(engine: (revision: String?, owner: uid_t)?, count: Int, output: EngineOutput?)>((nil, 0, nil))
    /// The provider whose engine runs or starts, on `work` only. Should NetworkExtension start a new one before the old
    /// one's stop, the old engine is closed first and its late stop leaves the new one's state and files alone.
    nonisolated(unsafe) private static var live: PacketTunnelProvider?
    /// Users who signed out while the sealed copy couldn't be read: a copy of theirs is never started, and is dropped once
    /// they connect again (or sign out once more while it can be read).
    private static func forgotten(_ uid: uid_t) -> URL { home.appending(path: "forgotten-\(uid)") }
    /// Whose engine runs: the only user whose app may watch or change it. It stays theirs through a failed reload.
    static var owner: uid_t? { running.withLock { $0.engine?.owner } }
    static var engine: Int { running.withLock { $0.count } }
    /// One snapshot for subscriptions: an owner returning after another start is still a different engine.
    static var subscription: (owner: uid_t?, engine: Int) { running.withLock { ($0.engine?.owner, $0.count) } }
    /// Capture the producer while subscribing; a later callback never looks up another server's policy.
    static func output(from engine: Int) -> EngineOutput? {
        running.withLock { $0.count == engine ? $0.output : nil }
    }
    /// The engine's count once it runs; nil halfway through a start or reload, and while stopped.
    static var runningEngine: Int? { running.withLock { $0.engine?.revision == nil ? nil : $0.count } }
    /// Held by a Tailscale logout from its check of the engine to its answer, and passed by every start before it creates
    /// its command server: a logout checked against one user's engine can't reach a server another user's start creates.
    private static let logouts = NSLock()
    /// Counts withdrawals of the sealed copy (every persisting start, reload or seal, and every drop, withdraws it first): a
    /// seal asked before one is refused (see `seal`), even when the withdrawal's own seal then failed.
    private static let seals = Mutex(0)
    static var sealCount: Int { seals.withLock { $0 } }
    static let pings = TunnelPingQueue()

    /// "Pause on trusted Wi-Fi": whether the app vouches for the Wi-Fi, told to the running engine on `work`. A trust
    /// withdrawn also resets the engine's connections, so none made directly lives on. An engine started since then never
    /// had that trust: its new connections stay.
    static let wifiTrust = WifiTrustBox { withdrawn in
        let engine = running.withLock { $0.count }
        work.async {
            guard let server = live?.server else { return }
            server.updateWIFIState()
            if withdrawn, running.withLock({ $0.count }) == engine { server.resetNetwork() }
        }
    }

    /// Whether [uid]'s running engine has rules that go by the Wi-Fi.
    static func goesByWifi(for uid: uid_t) -> Bool {
        work.sync { running.withLock { $0.engine?.owner == uid && $0.engine?.revision != nil } && live?.server?.needWIFIState() == true }
    }

    static func canPing(_ engine: Int, for uid: uid_t) -> Bool {
        running.withLock { $0.count == engine && $0.engine?.owner == uid && $0.engine?.revision != nil }
    }

    static func openPing(_ engine: Int, for uid: uid_t, target: TsPingTarget,
                         mayOpen: TunnelPingQueue.Check,
                         receive: @escaping TunnelPingQueue.Event) -> TunnelPingQueue.Close? {
        work.sync {
            guard canPing(engine, for: uid), let server = live?.server, mayOpen() else { return nil }
            return LibboxVerifiedPing.open(server, target: target, receive: receive)
        }
    }

    /// The count (`running`) of the engine an unattended start began from the credential-free fallback (`sealFallback`):
    /// a reload or a stop counts on, so only that engine is told as the fallback.
    private static let fallbackRun = Mutex<Int?>(nil)

    // Completion-handler overrides: Swift 6.2 crashes compiling the async ObjC thunks of these.
    /// Engine work runs here, never on NetworkExtension's queue: the engine calls back into setTunnelNetworkSettings,
    /// whose completion arrives on that queue, so blocking it would deadlock the start. One for the process, so the app's
    /// question about what runs is answered between starts, reloads and stops, never halfway through one.
    private static let work = DispatchQueue(label: "app.unbraid.engine")
    private var work: DispatchQueue { Self.work }

    static func makeTailscaleDNSRead() -> TailscaleDNSRead {
        TailscaleDNSRead(work: work)
    }

    static func hasTailscaleDNSServer(for engine: Int) -> Bool {
        dispatchPrecondition(condition: .onQueue(work))
        return runningEngine == engine && live?.server != nil
    }

    static func prepareTailscaleDNSRead(from engine: Int) -> (@Sendable () -> String?)? {
        dispatchPrecondition(condition: .onQueue(work))
        guard runningEngine == engine, let server = live?.server else { return nil }
        // Capture this server while on work. Libbox keeps a lease on the instance during the read.
        nonisolated(unsafe) let captured = server
        return {
            guard runningEngine == engine else { return nil }
            // ConfigVet fixes the tag to Compiler.tsTag. C-6 checks the backend is still Running.
            var error: NSError?
            let report = captured.tailscaleDNSConfig("home-ts", error: &error)
            return error == nil ? report : nil
        }
    }

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        nonisolated(unsafe) let options = options
        nonisolated(unsafe) let completionHandler = completionHandler
        stopAsked.withLock { $0 = false }
        work.async { self.start(options, completionHandler) }
    }

    private func start(_ options: [String: NSObject]?, _ completionHandler: @escaping (Error?) -> Void) {
        // Start options aren't authenticated (scutil passes any): all they can do is name a configuration the app staged
        // over XPC. Every other start (Connect on Demand, System Settings, scutil, a used or expired token) runs the sealed
        // copy as it is, and never seals: one failed attempt must not block every later one.
        Self.sweepSealedTemps()
        Self.dropForgotten()
        let token = Staging.token(in: options)
        let staged = token.flatMap { Staging.shared.take($0) }.flatMap { Self.letOut.allows($0.back, uid: $0.uid) ? $0 : nil }
        guard let source = staged.map({ ($0.config, $0.uid, $0.search, false) }) ?? Self.unattendedConfig() else {
            return completionHandler(Self.error(token == nil ? "Open unbraid to connect." : "The connection request expired. Try again."))
        }
        let (given, owner, search, fallback) = source
        let config: String
        do {
            // The engine runs (and the vault keeps) the checked copy, never the text as received.
            config = try ConfigVet.check(given)
        } catch {
            // A copy an older version sealed can lack what this one requires: the app seals a current one when it connects.
            // A Connect whose request expired fell back on that copy: trying again stages a current one.
            let message = token == nil ? "Open unbraid and connect once to update the saved connection."
                : staged == nil ? "The connection request expired. Try again." : Redact.clean(error.localizedDescription)
            return completionHandler(Self.error(message))
        }
        if let old = Self.live {
            // Another user's engine (still) runs: never replaced by a start of someone else's. One already running here (a
            // second start of this provider, or another provider's) is stopped first, its command server with it.
            guard Self.owner == nil || Self.owner == owner else { return completionHandler(Self.error(Ownership.otherUser)) }
            old.stop()
        }
        Self.live = self
        // Owned from here, before its command server is up: a stream that connects to it must already see whose it is,
        // and another user's app asking whether to stop it must already be told it isn't theirs.
        let output = EngineOutput()
        output.restrict(for: config)
        Self.running.withLock { $0 = ((nil, owner), $0.count + 1, output) }
        // A logout checked before this point finishes first: the server it could reach is closed by now, so it fails at
        // once. One that holds on (it never should) fails the start rather than reach this engine's server.
        guard Self.logouts.lock(before: Date(timeIntervalSinceNow: 10)) else {
            stop()
            return completionHandler(Self.error("The tunnel couldn't start. Try again."))
        }
        Self.logouts.unlock()
        do {
            let persist = staged?.persist ?? false
            if persist { try Self.invalidateConfig() }
            Self.setup()
            try Self.clearCache()
            let block = try Self.nextFakeBlock()
            let checked = try ConfigVet.fakeBlock(config, block)
            InboundHost.close()
            TaildropHost.close()
            ExitNodeHost.close()
            NetworksHost.close()
            ServeHost.close()
            let run = try Self.forOwner(checked, owner)
            Self.dropLeftovers()
            let runtime = try output.prepare(run)
            let platform = Platform(self, owner: owner, account: try ConfigVet.tailscaleAccount(config) ?? "", output: output)
            platform.use(search: search ?? profileSearch, for: run)
            let server: LibboxCommandServer = try output.native(.start) {
                try call { LibboxNewCommandServer(platform, platform, $0) }
            }
            self.platform = platform
            self.server = server
            try output.native(.start) { try server.start() }
            try Data(String(block).utf8).write(to: Self.fakePending, options: .atomic)
            try output.native(.start) {
                try Self.installStamps.startOrReload(runtime, on: InstallService(server: server))
            }
            try Data(String(block).utf8).write(to: Self.fakeCounter, options: .atomic)
            try Self.remove(Self.fakePending)
            fakeBlock = block
            held = block
            current = (config, search)
            Self.letOut.runs(staged?.back)
            Self.wifiTrust.runs(PauseOnWifi.homePeer(config))
            Self.blockChanged = .now
            exhausted = false
            watchPool()
            // Before the start completes: the app reads it once the tunnel shows connected.
            let count = Self.running.withLock { $0.engine = (Staging.revision(config, search: search), owner); return $0.count }
            platform.netbirdRuns(true)
            Self.fallbackRun.withLock { $0 = fallback && ConfigVet.isFallback(config) ? count : nil }
            TaildropHost.started(count, run: run)
            TaildropHost.arm(owner: owner, engine: count)
            ExitNodeHost.started(count, run: run)
            NetworksHost.started(count, run: run)
            ServeHost.started(count, checked: config)
            ExitNodeHost.arm(owner: owner, engine: count)
            NetworksHost.arm(owner: owner, engine: count)
            ServeHost.arm(owner: owner, engine: count)
            TailscaleWatch.refresh()
            // A stale copy's stand-in (`unattendedConfig`): told as such, so the app replaces it with the current setup.
            Self.staleRun.withLock { $0 = staged == nil && fallback && Self.staleSource ? count : nil }
            if persist { Self.persistOrStayInvalid(config, owner: owner, search: search, setup: staged?.setup) }
            installedStamp = Self.installStamps.current
            Log.info("start: completed")
            completionHandler(nil)
        } catch {
            stop()
            Log.error("start", error: error)
            completionHandler(Self.error(Redact.clean(error.localizedDescription)))
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        nonisolated(unsafe) let completionHandler = completionHandler
        // A start blocked on macOS applying its settings (it never completes once the session is stopping) gives way
        // first, so this stop isn't queued behind it until macOS's 20-second limit.
        stopAsked.withLock { $0 = true }
        settingsWait.withLock { $0 }?.abort()
        work.async { self.stop(); completionHandler() }
    }

    /// NE authenticates the owning app, not the user: [3] and a staging token swaps the running configuration, [2] and a
    /// reset token resets Tailscale. The token says whose app asked.
    override func handleAppMessage(_ data: Data, completionHandler: ((Data?) -> Void)?) {
        nonisolated(unsafe) let completionHandler = completionHandler
        work.async { self.reload(data, completionHandler) }
    }

    private func reload(_ data: Data, _ completionHandler: ((Data?) -> Void)?) {
        do {
            if data.first == 2 {
                guard let asked = Staging.shared.take(String(decoding: data.dropFirst(), as: UTF8.self), for: .reset) else { throw Fail("The reset expired. Try again.") }
                let account = asked.config == "*" ? nil : asked.config
                // Only the asker's staged changes go: another user's start waiting meanwhile is theirs.
                Staging.shared.clear(uid: asked.uid)
                // Their sealed copy (it may hold the account being reset) whether or not the engine is theirs to stop.
                let seal = Ownership.forget(asked.uid, seal: Self.seal()) ?? .keep
                switch Ownership.reset(asked.uid, running: Self.owner) {
                case .ownIdentity:
                    try Self.removeIdentity(asked.uid, account: account)
                    try Self.apply(seal, for: asked.uid)
                case .everything:
                    // A message that reached an older provider while a newer one runs: that engine isn't this one's to stop.
                    guard Self.live == nil || Self.live === self else { throw Fail("Not running") }
                    try Self.apply(seal, for: asked.uid)
                    // Stop all state writers before deleting both tsnet's directory and the sealed node identity.
                    let wasRunning = server != nil
                    stop()
                    // A tunnel started again meanwhile (System Settings, scutil) goes down with its engine: left up, it
                    // would route everything into nothing.
                    if wasRunning { cancelTunnelWithError(nil) }
                    try Self.removeIdentity(asked.uid, account: account)
                    // "tailscale": the identity an older version kept for whoever connected; nobody's now. "Working/tailscale":
                    // tsnet's folder, which older versions shared between users.
                    if account == nil {
                        for url in [Self.vault.dir.appending(path: "tailscale"), Self.home.appending(path: "Working/tailscale"), Self.taildrop] { try Self.remove(url) }
                    }
                }
                completionHandler?(EngineAck.done)
            } else if data.first == 3 {
                // The configuration itself was staged over XPC; the message only names it.
                guard let staged = Staging.shared.take(String(decoding: data.dropFirst(), as: UTF8.self)) else { throw Fail("The change expired. Try again.") }
                guard Self.live === self, let server, let owner = Self.owner else { throw Fail("Not running") }
                // Checked again here, where engine changes are serialised: the owner may have changed since staging.
                guard owner == staged.uid else { throw Fail(Ownership.otherUser) }
                guard Self.letOut.allows(staged.back, uid: owner) else { throw Fail("The change expired. Try again.") }
                let config = try replace(with: staged.config, back: staged.back, search: staged.search, owner: owner, server: server) {
                    if staged.persist { try Self.invalidateConfig() }
                }
                // Running but not sealed is its own answer: Connect on Demand can't start this configuration.
                let sealed = !staged.persist || Self.persistOrStayInvalid(config, owner: owner, search: staged.search, setup: staged.setup)
                completionHandler?(sealed ? EngineAck.done : EngineAck.unsealed)
            } else { throw Fail("Unknown request") }
        } catch { completionHandler?(Data(Redact.clean(error.localizedDescription).utf8)) }
    }

    /// Runs [json] in place of the running engine, once checked, and returns it as checked. [first] runs right before
    /// anything changes. [back]: see `LetOut.Hold`.
    @discardableResult
    private func replace(with json: String, back: String? = nil, search: String?, owner: uid_t, server: LibboxCommandServer, first: () throws -> Void) throws -> String {
        guard let output = platform?.output else { throw Fail("Not running") }
        output.restrict(for: json)
        let config = try ConfigVet.check(json)
        guard let block = fakeBlock else { throw Fail("Not running") }
        // On the engine's block and cache file (the block a failed move already advanced to), unless they can't
        // be kept (`FakePool.needsNewTable`).
        let fresh = FakePool.needsNewTable(ran: block == held, cacheBytes: try Self.cacheBytes(), refused: refused)
        let target = fresh ? ConfigVet.nextFakeBlock(block) : block
        let run = try Self.forOwner(ConfigVet.fakeBlock(config, target), owner)
        try first()
        // A failed move stays the extension's to retry until this reload asks the engine to run.
        if fresh { try newTable(target) }
        // From here this reload is its caller's to see through.
        failedRotation = nil
        try swap(run, config: config, search: search, owner: owner, server: server)
        Self.letOut.runs(back)
        if fresh {
            recordBlock(target)
            Log.info("fake addresses: reloaded on the next block")
        }
        return config
    }

    /// Runs [run] ([config] owned and on its block) in place of the running engine, and returns its count. The engine
    /// closes the old service before building the new one: a failure leaves neither running (`running` then names no
    /// revision, and the tunnel holds traffic until a reload, stop or start).
    @discardableResult
    private func swap(_ run: String, config: String, search: String?, owner: uid_t, server: LibboxCommandServer) throws -> Int {
        guard let output = platform?.output else { throw Fail(EngineOutput.Failure.reload.rawValue) }
        InboundHost.close()
        TaildropHost.close()
        ExitNodeHost.close()
        NetworksHost.close()
        ServeHost.close()
        // The app's word on a Wi-Fi is about one home: it ends before an engine with another one runs.
        if PauseOnWifi.homePeer(run) != current.flatMap({ PauseOnWifi.homePeer($0.config) }) { Self.wifiTrust.runs(nil) }
        // Also when the reload is refused and the old engine stays: it opens again for that one, never for a failed one.
        defer {
            TaildropHost.arm(owner: Self.owner, engine: Self.runningEngine)
            ExitNodeHost.arm(owner: Self.owner, engine: Self.runningEngine)
            NetworksHost.arm(owner: Self.owner, engine: Self.runningEngine)
            ServeHost.arm(owner: Self.owner, engine: Self.runningEngine)
            Self.wifiTrust.runs(Self.runningEngine == nil ? nil : current.flatMap { PauseOnWifi.homePeer($0.config) })
        }
        let count = try output.runConfiguration(run, .reload, cacheRefused: { self.refused = $0 }) { runtime in
            platform?.netbirdRuns(false)
            let count = Self.running.withLock { $0.engine?.revision = nil; $0.count += 1; return $0.count }
            // The old engine is gone only from here on: a reload refused before this point leaves its stamp.
            self.installedStamp = nil
            Self.pings.stop(engine: count - 1)
            // The new engine opens the tun again, and with it the resolver's search domain: no restart for a new one.
            // Its Tailscale identity is told again once it has read its state.
            // A configuration without Tailscale reads no state: only another account replaces the callbacks.
            var server = server
            let next = try ConfigVet.tailscaleAccount(config)
            let account = next ?? platform?.account ?? ""
            if serverStartFailed || TailscaleIdentity.needsNewCallbacks(current: platform?.account, retired: platform?.identityRetired == true, next: next) {
                // The state callbacks carry no path. Give each account its own callback object,
                // including on rollback, and retire the old one before starting the replacement.
                let next = Platform(self, owner: owner, account: account, output: output)
                let replacement: LibboxCommandServer = try call { LibboxNewCommandServer(next, next, $0) }
                if !serverStartFailed { try Self.installStamps.stop(on: InstallService(server: server)) }
                server.close()
                platform?.close()
                platform = next
                self.server = replacement
                server = replacement
                serverStartFailed = true
                try server.start()
                serverStartFailed = false
            }
            platform?.use(search: search ?? profileSearch, for: run)
            platform?.forgetIdentity()
            try Self.installStamps.startOrReload(runtime, on: InstallService(server: server))
            return count
        }
        Self.running.withLock { $0.engine = (Staging.revision(config, search: search), owner) }
        platform?.netbirdRuns(true)
        TaildropHost.started(count, run: run)
        ExitNodeHost.started(count, run: run)
        NetworksHost.started(count, run: run)
        ServeHost.started(count, checked: config)
        current = (config, search)
        held = fakeBlock
        refused = false
        failedRotation = nil
        TailscaleWatch.refresh()
        installedStamp = Self.installStamps.current
        return count
    }

    /// Before an engine is asked to run on block [next] with a new table: the block is recorded as tried, as at a
    /// start, then the cache file is deleted, so the engine never opens one it refused or one that holds another
    /// block's names (a running engine keeps the deleted file open until the reload closes it; the new one creates its
    /// own). A failure leaves the running engine its block and, unless the deletion itself failed halfway, its file.
    private func newTable(_ next: Int) throws {
        try Data(String(next).utf8).write(to: Self.fakePending, options: .atomic)
        try Self.clearCache()
        // From here the old table is gone and the engine may hand out the next block's addresses: a later reload must
        // never go back to the old block, whose addresses programs still hold.
        fakeBlock = next
        refused = false
        Self.blockChanged = .now
        exhausted = false
    }

    private func watchPool() {
        pool?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: work)
        let every = DispatchTimeInterval.seconds(Int(FakePool.every.components.seconds))
        timer.schedule(deadline: .now() + every, repeating: every, leeway: .seconds(5))
        timer.setEventHandler { [weak self] in self?.checkPool() }
        timer.resume()
        pool = timer
    }

    /// The engine never hands a stand-in address to a second name while its block stays, so a block running low is
    /// replaced by the next (`FakePool`). Before the move is due, nothing is handed out twice: lookups of new names fail
    /// until then, so a flood of lookups can make new lookups fail for a while, never move anyone's traffic.
    private func checkPool() {
        guard Self.live === self, let server, let current, let block = fakeBlock, let owner = Self.owner else { return }
        let engine = Self.runningEngine
        if let replaced = failedRotation, FakePool.retries(failedRotation: true, engineRunning: engine != nil) {
            return retryRotation(on: block, current, owner: owner, replaced: replaced, server: server)
        }
        guard let engine else { return }
        switch FakePool.step(remaining: Int(LibboxFakeIPRemaining()), since: Self.blockChanged.map { .now - $0 }) {
        case .nothing: break
        case .wait(let out):
            guard out, !exhausted else { break }
            exhausted = true
            Log.error("fake addresses: block used up before the next move is due, new lookups fail until then")
        case .rotate: rotate(from: block, current, owner: owner, engine: engine, server: server)
        }
    }

    /// Reloads the same configuration on the next block, recorded as a start records its block. The new store starts
    /// empty (its range changed), addresses of the old block are refused as stale (`ConfigVet.fakeBlock`), and programs
    /// look their names up again.
    private func rotate(from block: Int, _ current: (config: String, search: String?), owner: uid_t, engine: Int, server: LibboxCommandServer) {
        let next = ConfigVet.nextFakeBlock(block)
        // Also when the move fails: it is tried again no sooner than a regular one.
        Self.blockChanged = .now
        exhausted = false
        do {
            let run = try Self.forOwner(ConfigVet.fakeBlock(current.config, next), owner)
            try newTable(next)
            do {
                let count = try swap(run, config: current.config, search: current.search, owner: owner, server: server)
                // The same configuration: still the fallback if it was.
                Self.fallbackRun.withLock { if $0 == engine { $0 = count } }
                Self.staleRun.withLock { if $0 == engine { $0 = count } }
            } catch {
                // Down now, traffic held by the tunnel: tried again at every check, on this same block.
                failedRotation = engine
                throw error
            }
            Log.info("fake addresses: moved to the next block")
            recordBlock(next)
        } catch { Log.error("fake addresses: move failed", error: error) }
    }

    /// The reload of a failed move, again: the same checked configuration on the same (already advanced) block and its
    /// cache file, or on the next block from a deleted one if the engine refused that file (`FakePool.needsNewTable`).
    /// Its failures were logged once, with the move.
    private func retryRotation(on block: Int, _ current: (config: String, search: String?), owner: uid_t, replaced: Int, server: LibboxCommandServer) {
        var target = block
        guard let bytes = try? Self.cacheBytes() else { return }
        if FakePool.needsNewTable(ran: block == held, cacheBytes: bytes, refused: refused) {
            target = ConfigVet.nextFakeBlock(block)
            guard (try? newTable(target)) != nil else { return }
        }
        guard let run = try? Self.forOwner(ConfigVet.fakeBlock(current.config, target), owner),
              let count = try? swap(run, config: current.config, search: current.search, owner: owner, server: server) else { return }
        Self.fallbackRun.withLock { if $0 == replaced { $0 = count } }
        Self.staleRun.withLock { if $0 == replaced { $0 = count } }
        Log.info("fake addresses: the move to the next block succeeded on a retry")
        recordBlock(target)
    }

    /// As a start: a failure here leaves the pending block, which the next start then skips.
    private func recordBlock(_ block: Int) {
        do {
            try Data(String(block).utf8).write(to: Self.fakeCounter, options: .atomic)
            try Self.remove(Self.fakePending)
        } catch { Log.error("fake addresses: block not recorded", error: error) }
    }

    /// The search domain older versions of the app put into the VPN profile, for a configuration staged or sealed without
    /// one ("" for none).
    private var profileSearch: String {
        let search = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["search"] as? String ?? ""
        return Staging.isSearchDomain(search) ? search : ""
    }

    /// NetworkExtension passes only NSError text to the app: a Swift error's description would be lost.
    private static func error(_ text: String) -> NSError { NSError(domain: "app.unbraid", code: 1, userInfo: [NSLocalizedDescriptionKey: text]) }

    override func sleep(completionHandler: @escaping () -> Void) {
        nonisolated(unsafe) let completionHandler = completionHandler
        Self.wifiTrust.sleep()
        NetworksHost.sleep()
        ServeHost.sleep()
        work.async { self.platform?.prepareForSleep(); self.server?.pause(); completionHandler() }
    }
    override func wake() {
        // Before the engine goes on: whatever is vouched for now is vouched for anew.
        Self.wifiTrust.wake()
        NetworksHost.changed()
        work.async {
            ServeHost.wake(owner: Self.owner, engine: Self.runningEngine)
            self.server?.wake()
            self.platform?.networkWoke()
        }
    }

    private func stop() {
        platform?.netbirdRuns(false)
        // A newer provider's engine runs (see `live`): its gates, owner, cache and files stay.
        let mine = Self.live == nil || Self.live === self
        if mine {
            InboundHost.close()
            TaildropHost.close()
            ExitNodeHost.close()
            NetworksHost.close()
            ServeHost.stopped()
        }
        installedStamp = nil
        if Self.live === self { Self.pings.stop(engine: Self.engine) }
        if let server { try? Self.installStamps.stop(on: InstallService(server: server)) }
        server?.close()
        server = nil
        serverStartFailed = false
        platform?.close()
        platform = nil
        fakeBlock = nil
        held = nil
        refused = false
        current = nil
        failedRotation = nil
        pool?.cancel()
        pool = nil
        guard mine else { return }
        Self.letOut.runs(nil)
        Self.live = nil
        Self.wifiTrust.wake()
        Self.wifiTrust.runs(nil)
        Self.running.withLock { $0 = (nil, $0.count + 1, nil) }
        // The engine's cache names every domain looked up: it never outlives a connection.
        do { try Self.clearCache() } catch { Log.error("cache cleanup", error: error) }
        Self.dropLeftovers()
    }

    /// What older versions left: files tailnet peers sent the engine (this one takes none), and tsnet's folder they shared
    /// between users (each user's engine has its own now). Removed at every start and stop.
    private static func dropLeftovers() {
        for url in [taildrop, home.appending(path: "Working/tailscale")] {
            do { try remove(url) } catch { Log.error("cleanup", error: error) }
        }
    }

    /// A failed write must never leave an older policy available to an unattended start.
    private static func invalidateConfig() throws {
        seals.withLock { $0 += 1 }
        try Data().write(to: invalidConfig, options: .atomic)
    }

    /// The tunnel runs even when its config can't be sealed (an unreadable keychain key): the invalid marker set before
    /// it stays, so Connect on Demand refuses to start from an older copy until the app connects again. False then: the
    /// app keeps Connect on Demand off and says so.
    @discardableResult
    private static func persistOrStayInvalid(_ config: String, owner: uid_t, search: String?, setup: String?) -> Bool {
        do { try persist(config, owner: owner, search: search, setup: setup); return true } catch { Log.error("config not sealed", error: error); return false }
    }

    /// The count (`running`) of the engine an unattended start began from a stale copy's fallback (`unattendedConfig`).
    private static let staleRun = Mutex<Int?>(nil)
    /// Whether the last `unattendedConfig` answered with a stale copy's fallback. Engine queue only.
    nonisolated(unsafe) private static var staleSource = false

    /// Where [uid]'s latest setup stamp and fallback are kept (`noteSetup`).
    private static func noteName(_ uid: uid_t) -> String { "setup-\(uid)" }

    /// [uid]'s latest noted setup, telling one that can't be read now from none.
    private static func noted(_ uid: uid_t) -> (SetupStamp.Noted, fallback: String?) {
        do {
            guard let data = try vault.open(noteName(uid)) else { return (.none, nil) }
            guard let n = SetupStamp.decode(data) else { return (.unreadable, nil) }
            return (.stamp(n.stamp), n.fallback.isEmpty ? nil : n.fallback)
        } catch { return (.unreadable, nil) }
    }

    /// What an unattended start runs: the sealed copy while it carries its owner's latest setup stamp; one made from an
    /// older setup (changed while the tunnel was off or paused, and not resealed) gives way to that setup's credential-free
    /// fallback, which keeps the Mac online without running what the change ruled out (`SetupStamp.unattended`).
    private static func unattendedConfig() -> (String, uid_t, String?, Bool)? {
        staleSource = false
        guard let c = sealedConfig(), let data = vault.read("config") else { return nil }
        let (note, fallback) = noted(c.1)
        let usable = fallback.flatMap { f in (try? ConfigVet.check(f)).flatMap { ConfigVet.isFallback($0, blocks: true) ? $0 : nil } }
        switch SetupStamp.unattended(sealed: SetupStamp.of(sealed: data), fallbackCopy: c.3 && ConfigVet.isFallback(c.0), noted: note, hasFallback: usable != nil) {
        case .sealed:
            if note == .none { Log.info("start: the sealed copy (no setup noted)") } else { Log.info("start: the sealed copy, of the latest setup") }
            return c
        case .fallback:
            Log.info("start: the sealed copy predates the latest setup; running its fallback")
            staleSource = true
            return usable.map { ($0, c.1, "", true) }
        case .refused:
            Log.info("start: the sealed copy predates the latest setup and no fallback is noted")
            return nil
        }
    }

    /// Keeps [uid]'s latest setup stamp and its fallback ([fallback], checked; "" for none). See `SetupStamp`.
    /// Not once [deadline] (system uptime) has passed: checked where notes are serialised, so one the app gave up on never
    /// lands after a newer one.
    static func noteSetup(_ stamp: String, fallback: String, for uid: uid_t, before deadline: UInt64) -> [String: String] {
        work.sync {
            guard DispatchTime.now().uptimeNanoseconds < deadline else { return ["error": "The request expired"] }
            guard let data = SetupStamp.encode(stamp: stamp, fallback: fallback), vault.write(noteName(uid), data) else {
                return ["error": "The setup could not be noted"]
            }
            sweepSealedTemps()
            if fallback.isEmpty { Log.info("setup noted, without a fallback") } else { Log.info("setup noted") }
            return ["result": "ok"]
        }
    }

    /// The copy an unattended start runs, whose it is, its search domain and whether it is the fallback (`sealFallback`):
    /// none while a newer one failed to seal, nor one an older version sealed without an owner or before IVPN's preshared key (`SealedPolicy.format`), nor one of a user who
    /// signed out since.
    private static func sealedConfig() -> (String, uid_t, String?, Bool)? {
        guard !FileManager.default.fileExists(atPath: invalidConfig.path), let data = vault.read("config"), SealedPolicy.accepts(data, appStarted: false), let p = SealedPolicy.decode(data),
              !FileManager.default.fileExists(atPath: forgotten(p.owner).path) else { return nil }
        return (p.config, p.owner, p.search, p.fallback)
    }

    /// `sealedConfig` as checked, when the extension takes it: what an unattended start would run (`revisions` tells it).
    private static func startableConfig() -> (String, uid_t, String?, Bool)? {
        sealedConfig().flatMap { c in (try? ConfigVet.check(c.0)).map { ($0, c.1, c.2, c.3) } }
    }

    /// Runs [change] (one that only edits the engine's own state, such as Tailscale's exit node) with engine work held: only
    /// if the engine is still the one counted [asked], [uid]'s, and running (not halfway through a start or reload), so
    /// nothing can replace it between this check and the change.
    static func whileRunning(_ asked: Int, for uid: uid_t, _ change: () -> Bool?) -> Bool? {
        work.sync {
            guard running.withLock({ $0.count == asked && $0.engine?.owner == uid && $0.engine?.revision != nil }) else { return false }
            return change()
        }
    }

    /// The engine finds its own endpoint in use, so a slow call never holds the engine's queue: the answer counts only
    /// if the engine asked for ran before and after it.
    static func withNetbirdEngine<T>(_ asked: Int, for uid: uid_t, _ read: () -> T?) -> T? {
        guard canPing(asked, for: uid) else { return nil }
        let answer = read()
        return canPing(asked, for: uid) ? answer : nil
    }

    /// Opens the way in for [uid] (`InboundHost`), if the engine still runs what the app judged and everything saved
    /// fits what it reports. [arm] was taken when the request arrived, so an Off that came since wins.
    static func openInbound(_ asked: Inbound.Open, for uid: uid_t) -> Inbound.Held.Hold? {
        work.sync {
            // The number first: any close from here on wins. An Off before it is refused by its moment.
            let arm = LibboxNextTailnetInboundArm()
            let (engine, count) = running.withLock { ($0.engine, $0.count) }
            guard engine?.owner == uid, engine?.revision == asked.revision, let server = live?.server, let rules = Inbound.Rules(asked.policy),
                  let record = InboundHost.record(uid), let node = InboundHost.node(uid, engine: count),
                  let sealed = Platform.sealedIdentity(for: uid, engine: count, node: node.stableID), record.node == sealed.id,
                  record.address != nil, record.address == node.ipv4 else { return nil }
            let instance = server.tailnetInboundInstance()
            guard instance != 0, InboundHost.opens(uid, at: asked.at) else { return nil }
            let what = Inbound.Held.What(owner: uid, revision: asked.revision, policy: asked.policy, instance: instance,
                                         stableID: node.stableID, userID: node.userID, addresses: node.addresses)
            // The app quit and is back: still open, for the same.
            if let hold = InboundHost.takeOver(what) { return hold }
            // Before the engine opens: its first question can come at once.
            let hold = InboundHost.willOpen(arm, what, rules: rules)
            let opened = server.openTailnetInbound(arm, instance: instance, stableID: node.stableID, userID: node.userID,
                                                   addresses: StringList(node.addresses))
            if !opened { _ = InboundHost.sessionEnded(hold) }
            return opened ? hold : nil
        }
    }

    /// The app's connection with [hold] ended. In turn with `openInbound`, so the end of an older connection never
    /// spoils a newer opening.
    static func inboundSessionEnded(_ hold: Inbound.Held.Hold) {
        work.async {
            guard InboundHost.sessionEnded(hold) else { return }
            // By the clock, so a sleeping Mac doesn't stretch it.
            work.asyncAfter(wallDeadline: .now() + .seconds(Int(Inbound.Held.comeBack.components.seconds))) { InboundHost.lastCall(hold) }
        }
    }

    /// What is let out for a Tailscale or NetBird sign-in. On `work`.
    nonisolated(unsafe) private static var letOut = LetOut.Hold()

    /// [uid]'s app is about to let a browser connect directly while a Tailscale sign-in waits.
    static func letOut(_ id: UUID, for uid: uid_t) -> Bool {
        work.sync {
            guard live != nil, owner == uid, letOut.begin(id, uid: uid) else { return false }
            // The app ends it itself at the limit; half a minute awake later, it is the extension's.
            work.asyncAfter(wallDeadline: .now() + .seconds(LetOut.limit)) {
                work.asyncAfter(deadline: .now() + .seconds(30)) { endLetOut(id) }
            }
            return true
        }
    }

    /// The app's connection [id] ended: it put the browser back, or it quit or couldn't.
    static func letOutEnds(_ id: UUID) { work.async { endLetOut(id) } }

    private static func endLetOut(_ id: UUID) { if letOut.end(id) { live?.putBrowserBack() } }

    /// Runs the rules without the exception, if the ones that run have it.
    private func putBrowserBack() {
        guard let back = Self.letOut.back, Self.letOut.grant == nil, Self.live === self, let server, let owner = Self.owner, let current else { return }
        if let engine = Self.runningEngine {
            do {
                try replace(with: back, search: current.search, owner: owner, server: server) {}
                return Log.info("sign-in browser: back on its route")
            } catch {
                Log.error("sign-in browser", error: error)
                // Refused, and the engine still runs with the browser out.
                if Self.runningEngine != nil { return work.asyncAfter(deadline: .now() + .seconds(30)) { [weak self] in self?.putBrowserBack() } }
                failedRotation = engine
            }
        }
        // Down, its traffic held by the tunnel: what a check of the pool tries again is without the exception.
        self.current = (back, current.search)
        Self.letOut.runs(nil)
    }

    /// Runs a Tailscale logout's check and request (see `logouts`).
    static func loggingOut<T>(_ logout: () -> T) -> T { logouts.withLock(logout) }

    /// A copy kept for a user who signed out while it couldn't be read, readable again now: it is theirs, so it goes, and
    /// their marker with it. Checked whenever the engine starts or the copy is asked about.
    private static func dropForgotten() {
        dispatchPrecondition(condition: .onQueue(work))
        // The copy a failed drop was for (none sealed since): removed now if it can be.
        if FileManager.default.fileExists(atPath: dropPending.path) {
            do {
                try invalidateConfig()
                try remove(vault.dir.appending(path: "config"))
                try remove(dropPending)
                sweepSealedTemps()
            } catch { Log.error("pending drop", error: error) }
        }
        guard (try? FileManager.default.contentsOfDirectory(atPath: home.path))?.contains(where: { $0.hasPrefix("forgotten-") }) == true,
              let o = Ownership.signedOut(seal(), forgotten: { FileManager.default.fileExists(atPath: forgotten($0).path) }) else { return }
        do { try apply(.drop, for: o) } catch { Log.error("signed-out copy", error: error) }
    }

    /// A drop of the sealed copy failed: it is the one to remove, until a newer one is sealed (`persist`).
    private static var dropPending: URL { home.appending(path: "config.drop-pending") }

    /// The id of the latest sealing (`persist`): a drop names it, so one that comes late never drops a newer copy.
    private static var sealId: URL { home.appending(path: "config-id") }

    /// What `uid`'s app is told names the sealed copy now (`Ownership.sealing`). An id that exists but can't be read
    /// fences nothing: a drop then stands (`Ownership.forgetStands`).
    private static func sealing(_ uid: uid_t) -> String? {
        let exists = FileManager.default.fileExists(atPath: sealId.path)
        let id = exists ? (try? Data(contentsOf: sealId)).map { String(decoding: $0, as: UTF8.self) } : nil
        return Ownership.sealing(uid, seal: seal(), id: id, unreadable: exists && id == nil)
    }

    /// Whose the sealed copy is, telling one that can't be read now from none at all.
    private static func seal() -> Ownership.Seal {
        do {
            guard let data = try vault.open("config") else { return .none }
            return SealedPolicy.decode(data).map { .owner($0.owner) } ?? .legacy
        } catch { return .unreadable }
    }

    /// After a sign-out: the sealed copy may hold the account's credentials, and anyone can start it (scutil, Connect on
    /// Demand). Dropped with everything this user staged, in one step with engine changes; another user's engine, sealed
    /// copy and staged changes are left alone (see `Ownership.forget`). A request that comes late, after [uid]'s app sealed
    /// a newer copy than the one it named ([expected]), leaves that copy (`Ownership.forgetStands`); what they staged goes
    /// either way, and seals they asked for before it are refused.
    static func forget(_ uid: uid_t, expected: String) -> String {
        work.sync {
            dropForgotten()
            Staging.shared.clear(uid: uid)
            let current = sealing(uid)
            guard Ownership.forgetStands(expected: expected, current: current) else { return "superseded" }
            let pending = FileManager.default.fileExists(atPath: dropPending.path)
            guard let step = Ownership.forget(uid, seal: seal(), dropPending: pending) else { return "foreign" }
            var applied = false
            do { try apply(step, for: uid); applied = true } catch { Log.error("forget", error: error) }
            // A drop that failed is remembered with the copy it was for: it still goes, at the next drop or start
            // (`dropForgotten`), until a newer copy is sealed.
            if step == .drop {
                if applied { try? remove(dropPending) } else { try? Data().write(to: dropPending, options: .atomic) }
            }
            // Without a readable id nothing tells this copy from a newer one: also never started as theirs, until their app
            // seals again (which lifts that).
            if applied, current == Ownership.unreadableSealing, step == .drop { try? suppress(uid) }
            // Not dropped: at least never started as theirs meanwhile, and still owed (`Ownership.forgetResult`).
            let suppressed = !applied && step == .drop && (try? suppress(uid)) != nil
            return Ownership.forgetResult(step: step, applied: applied, suppressed: suppressed)
        }
    }

    /// Drops [uid]'s fallback once Connect on Demand is off: only the one sealed as [expected], still theirs and still a
    /// fallback (`Ownership.dropsFallback`); anything else stays ("kept"). Unlike a sign-out's drop, nothing they staged goes.
    static func dropFallback(_ uid: uid_t, expected: String) -> String {
        work.sync {
            let id = (try? Data(contentsOf: sealId)).map { String(decoding: $0, as: UTF8.self) }
            let fallback = sealedConfig().map { $0.1 == uid && $0.3 && ConfigVet.isFallback($0.0) } ?? false
            guard Ownership.dropsFallback(uid, expected: expected, current: id, seal: seal(), fallback: fallback) else { return "kept" }
            do { try apply(.drop, for: uid); return "ok" } catch { Log.error("fallback not dropped", error: error); return "failed" }
        }
    }

    /// Check and erase between engine changes. A full reset also withdraws the seal and can stop the tunnel.
    static func resetUnusedIdentity(_ uid: uid_t, account: String, engine: Int, epoch: Int, before deadline: UInt64) -> Bool {
        work.sync {
            guard DispatchTime.now().uptimeNanoseconds < deadline,
                  Ownership.mayResetUnusedIdentity(uid, running: owner, engine: (engine, runningEngine),
                                                   epoch: (epoch, Staging.shared.epoch(for: uid)), current: live?.current?.config,
                                                   sealed: { try vault.open("config") }),
                  DispatchTime.now().uptimeNanoseconds < deadline else { return false }
            Staging.shared.clear(uid: uid)
            // A call that still uses the engine before this one keeps it open past the reload, and it may save its state yet.
            if live?.platform?.account == account { live?.platform?.retireIdentity() }
            do { try removeIdentity(uid, account: account); return true } catch { return false }
        }
    }

    /// A reset by [uid] while another user's engine runs removes only [uid]'s own Tailscale identity, which isn't in use.
    /// False when no other user's engine runs: the reset then goes to the tunnel, which may stop the engine.
    static func resetIdentity(_ uid: uid_t, account: String?) throws -> Bool {
        try work.sync {
            guard !Ownership.mayStage(uid, running: owner) else { return false }
            Staging.shared.clear(uid: uid)
            try removeIdentity(uid, account: account)
            try apply(Ownership.forget(uid, seal: seal()) ?? .keep, for: uid)
            return true
        }
    }

    static func selectSharingAccount(_ uid: uid_t, account: String) -> Bool {
        work.sync { prepareSharing(uid, account: account) }
    }

    private static func prepareSharing(_ uid: uid_t, account: String) -> Bool {
        let ready = vault.prepareSharing(uid, account: account) { try stopSharing(uid) }
        if !ready { Log.error("Sharing could not be reset for the selected account") }
        return ready
    }

    private static func stopSharing(_ uid: uid_t) throws {
        let inbound = InboundHost.turnOff(uid, at: DispatchTime.now().uptimeNanoseconds)
        let files = TaildropHost.turnOff(uid), exit = ExitNodeHost.turnOff(uid), networks = NetworksHost.turnOff(uid)
        let serve = ServeHost.turnOff(uid)
        guard inbound, files, exit, networks, serve else { throw Fail("Could not stop sharing") }
    }

    private static func removeIdentity(_ uid: uid_t, account: String?) throws {
        try vault.removeSharing(uid, account: account) { try stopSharing(uid) }
        do {
            for dir in [vault.dir, home.appending(path: "Working")] where FileManager.default.fileExists(atPath: dir.path) {
                for name in try FileManager.default.contentsOfDirectory(atPath: dir.path)
                    where ConfigVet.matchesState(name, uid: uid, account: account) {
                    try remove(dir.appending(path: name))
                }
            }
        } catch { throw Fail("Could not delete Tailscale data") }
        sweepSealedTemps()
    }

    /// What [uid]'s engine runs and what an unattended start would run for them, as revisions: `.connected` alone proves
    /// neither. See `Ownership.revisions`.
    static func revisions(for uid: uid_t) -> [String: String] {
        work.sync {
            dropForgotten()
            let sealed = startableConfig().map { (revision: Staging.revision($0.0, search: $0.2), owner: $0.1, fallback: $0.3 && ConfigVet.isFallback($0.0)) }
            let (engine, count) = running.withLock { ($0.engine.map { ($0.revision, $0.owner) }, $0.count) }
            let stale = staleRun.withLock { $0 == count }
            var out = Ownership.revisions(uid, running: engine, sealed: sealed.map { ($0.revision, $0.owner) },
                                          fallback: (fallbackRun.withLock { $0 == count } && !stale, sealed?.fallback == true))
            // This user's engine runs a stale copy's fallback: the app takes it over with the current setup.
            if stale, engine?.1 == uid { out["stale-running"] = "1" }
            out["seal"] = sealing(uid)
            // Which engine, for the owner: one restarted on its own (a move to fresh stand-in addresses) runs the same
            // revision, and a node speed test must still tell it from the one it switched.
            if engine?.1 == uid {
                out["engine"] = String(count)
                out["unused-identity-reset"] = "1"
            }
            return out
        }
    }

    static func installedSetup(for uid: uid_t) -> [String: String] {
        work.sync {
            let revision = running.withLock { state in
                state.engine?.owner == uid ? state.engine?.revision : nil
            }
            return InstalledSetupWire.reply(stamp: live?.installedStamp, revision: revision)
        }
    }

    /// Seals [config] for [uid]'s unattended starts without running it: a pause runs another configuration, and what
    /// Connect on Demand would start must still block what the user blocked meanwhile. Only while [uid]'s engine runs
    /// (see `Ownership.maySeal`): the same engine as when asked, no sign-out or reset by [uid] since, and no other copy
    /// withdrawn since. Once the older copy is withdrawn, a failure leaves none ("invalid"): an older policy never stays
    /// available.
    static func seal(_ config: String, search: String?, setup: String?, for uid: uid_t, asked: (epoch: Int, engine: Int, seals: Int)) -> [String: String] {
        work.sync {
            if let refused = Ownership.maySeal(uid, running: owner, epoch: (asked.epoch, Staging.shared.epoch(for: uid)),
                                               engine: (asked.engine, engine), seals: (asked.seals, sealCount)) { return refused }
            do { try invalidateConfig() } catch { return ["error": Redact.clean(error.localizedDescription)] }
            do {
                try persist(config, owner: uid, search: search, setup: setup)
                return ["durable": Staging.revision(config, search: search)]
            } catch {
                Log.error("config not sealed", error: error)
                return ["error": Redact.clean(error.localizedDescription), "invalid": "1"]
            }
        }
    }

    /// Returns the new sealing's id.
    @discardableResult
    private static func persist(_ config: String, owner: uid_t, search: String?, fallback: Bool = false, setup: String? = nil) throws -> String {
        guard ConfigVet.sealable(config) else { throw Fail("A proxy server's configuration is never sealed") }
        // A new id for every sealing, written first: a copy written after it never carries an older one (`sealing`).
        let id = UUID().uuidString
        let previous = try? Data(contentsOf: sealId)
        try Data(id.utf8).write(to: sealId, options: .atomic)
        // One sealed file for all of it: a crash can't pair one user's configuration with another's ownership.
        guard let data = SealedPolicy.encode(config, owner: owner, search: search, fallback: fallback, setup: setup), vault.write("config", data) else {
            // Nothing was sealed (a failed write never replaces the file): the copy there is still the one the previous id
            // names, so a drop naming it must still stand. Without that id, none: a drop then stands (`forgetStands`).
            if previous.map({ (try? $0.write(to: sealId, options: .atomic)) == nil }) ?? true { try? remove(sealId) }
            throw Fail("Tunnel configuration not saved")
        }
        // Sealed by their app since they signed out: this copy holds what they use now. Until both markers are gone,
        // nothing starts it, and the app is told it isn't sealed. A drop still pending was for the copy this replaced.
        try remove(forgotten(owner))
        try remove(dropPending)
        try remove(invalidConfig)
        return id
    }

    /// Seals [config], which can use no account and lets traffic out as Direct does (`ConfigVet.isFallback`, checked by the
    /// caller), as [uid]'s copy in place of one a sign-out or erase removed while Connect on Demand couldn't be turned off:
    /// it then starts a tunnel that keeps the Mac online (with the kill switch, nothing else would) rather than fail again
    /// and again. Only where nothing an unattended start runs is sealed, and never over another user's copy
    /// (`Ownership.mayFallback`: "kept"), nor while another user's engine runs ("foreign"). Needs no running engine.
    /// "durable" and "seal": its revision and sealing; "error" otherwise. Not once [deadline] (system uptime) has passed.
    static func sealFallback(_ config: String, for uid: uid_t, before deadline: UInt64) -> [String: String] {
        work.sync {
            // Checked once the queue is ours (nothing below waits): the app stops waiting 5 s later than this.
            guard DispatchTime.now().uptimeNanoseconds < deadline else { return ["error": "The request expired"] }
            dropForgotten()
            guard Ownership.mayStage(uid, running: owner) else { return ["error": Ownership.otherUser, "foreign": "1"] }
            guard Ownership.mayFallback(uid, seal: seal(), startable: startableConfig() != nil,
                                        dropPending: FileManager.default.fileExists(atPath: dropPending.path)) else { return ["kept": "1"] }
            do {
                let id = try persist(config, owner: uid, search: "", fallback: true)
                return ["durable": Staging.revision(config, search: ""), "seal": id]
            } catch {
                Log.error("fallback not sealed", error: error)
                return ["error": Redact.clean(error.localizedDescription)]
            }
        }
    }

    private static func suppress(_ uid: uid_t) throws { try Data().write(to: forgotten(uid), options: .atomic) }

    /// What a sign-out or reset by [uid] does to the sealed copy (see `Ownership.SealStep`).
    private static func apply(_ step: Ownership.SealStep, for uid: uid_t) throws {
        switch step {
        case .keep: break
        case .suppress: try suppress(uid)
        case .drop:
            try invalidateConfig()
            try remove(vault.dir.appending(path: "config"))
            try remove(forgotten(uid))
            sweepSealedTemps()
        }
    }

    private static func sweepSealedTemps() {
        if !Sealed.sweepTemps(vault.dir) { Log.error("sealed: temp cleanup failed") }
    }

    private static func remove(_ url: URL) throws {
        if FileManager.default.fileExists(atPath: url.path) { try FileManager.default.removeItem(at: url) }
        guard !FileManager.default.fileExists(atPath: url.path) else { throw Fail("Could not delete saved data") }
    }

    private static var fakeCounter: URL { home.appending(path: "fake-ip-block") }
    private static var fakePending: URL { home.appending(path: "fake-ip-pending") }

    private static func nextFakeBlock() throws -> Int {
        // A start interrupted after the engine was asked to run may already have handed out addresses.
        let source = FileManager.default.fileExists(atPath: fakePending.path) ? fakePending : fakeCounter
        guard FileManager.default.fileExists(atPath: source.path) else { return 0 }
        // A counter that can't be read (damaged, or from a version with other blocks) must never stop every start, which
        // with the kill switch on would keep the Mac offline: any block is then as good as the next, so one is drawn.
        guard let data = try? Data(contentsOf: source), let last = Int(String(decoding: data, as: UTF8.self)),
              ConfigVet.fakeRanges.indices.contains(last) else {
            Log.error("fake addresses: counter unreadable, drawing a block")
            return ConfigVet.fakeRanges.indices.randomElement() ?? 0
        }
        return ConfigVet.nextFakeBlock(last)
    }

    /// The size of the engine's cache file, 0 when there is none; an error when that can't be told (nothing is then
    /// decided from it). Where libbox opens it: relative paths are resolved against its working path (`setup`).
    private static func cacheBytes() throws -> Int {
        var info = stat()
        if stat(home.appending(path: "Working/\(ConfigVet.cacheFile)").path, &info) == 0 { return Int(info.st_size) }
        guard errno == ENOENT else { throw Fail("Could not read the engine's cache") }
        return 0
    }

    /// Unlinked directly: gone means the system said so, or said there was none.
    private static func clearCache() throws {
        for suffix in ["", "-wal", "-shm", "-journal"] {
            for url in [home.appending(path: "Working/\(ConfigVet.cacheFile)\(suffix)"), home.appending(path: "\(ConfigVet.cacheFile)\(suffix)")] {
                guard unlink(url.path) == 0 || errno == ENOENT else { throw Fail("Could not delete \(url.lastPathComponent)") }
            }
        }
    }

    /// Engine paths and logging, once per process (at launch, see main.swift). The log keeps no lines: they could name
    /// sites and servers.
    static func setup() {
        guard !ready else { return }
        // libbox resolves relative state and cache paths against workingPath.
        for d in ["Working", "Temp"] { try? FileManager.default.createDirectory(at: home.appending(path: d), withIntermediateDirectories: true) }
        FileManager.default.changeCurrentDirectoryPath(home.path)
        let o = LibboxSetupOptions()
        o.basePath = home.path
        o.workingPath = home.appending(path: "Working").path
        o.tempPath = home.appending(path: "Temp").path
        #if DEBUG
        o.logMaxLines = 2000 // read by the app's debug trace only
        #else
        o.logMaxLines = 0
        #endif
        o.appMarketingVersion = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
        // Go writes a crash's trace (which can name hosts and addresses) to Working/CrashReport-*.log, and libbox files
        // the last run's under Working/crash_reports at every launch: a crash loop under Connect on Demand would add one
        // a launch. Debug builds keep only what the last run left, release builds nothing filed (the running process's
        // own report file stays: a crash is written there, and filed away and deleted at the next launch).
        let reports = home.appending(path: "Working/crash_reports")
        func dropReports() { do { try remove(reports) } catch { Log.error("crash reports", error: error) } }
        dropReports()
        var error: NSError?
        LibboxSetup(o, &error)
        InboundHost.install()
        ServeHost.install()
        TaildropHost.install()
        #if !DEBUG
        dropReports()
        #endif
        ready = error == nil
    }
}

/// Calls a gomobile constructor that reports failure through an NSError out-parameter.
func call<T>(_ f: (NSErrorPointer) -> T?) throws -> T {
    var error: NSError?
    let value = f(&error)
    if let error { throw error }
    guard let value else { throw Fail("Engine error") }
    return value
}
