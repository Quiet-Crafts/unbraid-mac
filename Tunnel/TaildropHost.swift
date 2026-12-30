import Foundation
@preconcurrency import Libbox
import Synchronization

/// "Send and receive files" in the extension: each user's saved choice beside their Tailscale state, and the one owner
/// of the engine's receive gate. Closing is always allowed, from any thread; only `arm` opens, on the provider's engine
/// queue. The rules are `Taildrop`'s.
enum TaildropHost {
    static let choices = Taildrop.Choices(read: { try PacketTunnelProvider.vault.open($0) },
                                          write: { PacketTunnelProvider.vault.write($0, $1) })
    private static let gate = Taildrop.Gate { LibboxSetTaildropReceiveAllowed($0) }
    /// The count of the engine that was started with a configuration that asks to receive; nil for none.
    private static let compiled = Mutex<Int?>(nil)

    /// The one send of the whole engine.
    private static let sends = Taildrop.SendSlot()

    /// Every start, reload and stop of the engine, and an Off: the gate shuts and a send ends. Never blocks on either.
    static func close() {
        sends.cancel()
        gate.close()
    }

    /// Send [files] to the device [peer] for [uid]. The handles are closed by the send, or here when it isn't started.
    /// The target is looked up here, never taken on the app's word. May block for the lookup: not the engine queue.
    static func send(_ uid: uid_t, peer: String, files: [Taildrop.SendFile],
                     report: @escaping @Sendable (Taildrop.SendState) -> Void) -> Result<Taildrop.SendJob, Taildrop.SendRefusal> {
        func refuse(_ why: Taildrop.SendRefusal) -> Result<Taildrop.SendJob, Taildrop.SendRefusal> {
            for file in files { try? file.handle.close() }
            return .failure(why)
        }
        let engine = PacketTunnelProvider.runningEngine
        let directory = PacketTunnelProvider.owner == uid ? TargetLookup.directory() : nil
        if let why = Taildrop.refusal(uid: uid, owner: PacketTunnelProvider.owner, engine: engine, choice: choices.state(uid),
                                      peer: peer, devices: directory?.devices, files: files) { return refuse(why) }
        guard let senderID = directory?.senderID else { return refuse(.notRunning) }
        guard let wire = LibboxSendWire() else { return refuse(.notRunning) }
        let allowed: @Sendable () -> Bool = {
            PacketTunnelProvider.owner == uid && PacketTunnelProvider.runningEngine == engine && choices.isOn(uid)
        }
        let job = Taildrop.SendJob(uid: uid, peer: peer, senderID: senderID, files: files, wire: wire, chunk: Int(LibboxTaildropChunkSize),
                                   valid: allowed, report: report)
        guard sends.take(job) else { return refuse(.busy) }
        return .success(job)
    }


    /// Once, at the extension's launch: what was kept too long goes now and then for as long as it runs.
    static func install() {
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue(label: "app.unbraid.files", qos: .utility))
        timer.schedule(deadline: .now(), repeating: .seconds(600), leeway: .seconds(60))
        timer.setEventHandler { sweep() }
        timer.resume()
        sweeper.withLock { $0 = timer }
    }
    private static let sweeper = Mutex<(any DispatchSourceTimer)?>(nil)
    /// Held around the counts of removed files.
    private static let counting = Mutex(())

    /// Every user's inbox: kept a day at most while their choice is on, emptied while it is off.
    static func sweep() {
        for uid in PacketTunnelProvider.inboxes() {
            // Closed first here too: an Off under way may not have shut the gate yet.
            choices.whileOff(uid) {
                shut(uid)
                purge(uid)
            }
            switch choices.state(uid) {
            case .off: break
            case .on:
                let lost = inbox(uid).expire(now: Date())
                if lost > 0 { counting.withLock { _ in _ = PacketTunnelProvider.vault.write(removed(uid), Data(String(count(uid) + lost).utf8)) } }
            // A choice that can't be read now decides nothing.
            case .unknown: break
            }
        }
    }

    private static func removed(_ uid: uid_t) -> String { "files-removed-\(uid)" }
    private static func count(_ uid: uid_t) -> Int {
        ((try? PacketTunnelProvider.vault.open(removed(uid))) ?? nil).flatMap { Int(String(decoding: $0, as: UTF8.self)) } ?? 0
    }
    /// The count of removed files, told once.
    private static func takeRemoved(_ uid: uid_t) -> Int {
        counting.withLock { _ in
            let n = count(uid)
            return n > 0 && PacketTunnelProvider.vault.write(removed(uid), nil) ? n : 0
        }
    }

    /// The next file for [uid]'s app (`CommandXPCProtocol.nextFile`): only for the user whose engine runs.
    static func next(_ uid: uid_t, skip: Set<String>) -> (FileHandle?, [String: String]) {
        guard PacketTunnelProvider.owner == uid else { return (nil, [:]) }
        sweep()
        guard Taildrop.mayServe(uid, owner: PacketTunnelProvider.owner, choice: choices.state(uid)) else { return (nil, [:]) }
        var info: [String: String] = [:]
        let lost = takeRemoved(uid)
        if lost > 0 { info["removed"] = String(lost) }
        let inbox = inbox(uid)
        guard let entry = inbox.next(skip: skip), let file = inbox.open(entry) else { return (nil, info) }
        info["id"] = entry.id
        info["name"] = entry.name
        info["size"] = String(entry.size)
        info["sender"] = SenderLookup.sender(of: entry.name)
        // Looked at again after the wait: an Off, a stop or another owner meanwhile, and nothing is handed out.
        guard Taildrop.mayServe(uid, owner: PacketTunnelProvider.owner, choice: choices.state(uid)) else { return (nil, [:]) }
        return (file, info)
    }

    /// [uid]'s own copy of a file their app has saved; the id names nothing outside their own inbox.
    static func saved(_ uid: uid_t, id: String) -> Bool { inbox(uid).remove(id) }

    /// The engine counted [engine] now runs [run].
    static func started(_ engine: Int, run: String) {
        compiled.withLock { $0 = ConfigVet.receivesFiles(run) ? engine : nil }
    }

    /// Opens the gate if everything fits now (`Taildrop.mayOpen`). On the provider's engine queue only.
    static func arm(owner: uid_t?, engine: Int?) {
        let ticket = gate.ticket()
        let choice = owner.map { choices.state($0) } ?? .off
        guard Taildrop.mayOpen(owner: owner, engine: engine, compiled: compiled.withLock({ $0 }), choice: choice) else { return }
        gate.open(ticket)
    }

    static func inbox(_ uid: uid_t) -> Taildrop.Inbox { Taildrop.Inbox(directory: PacketTunnelProvider.inbox(uid)) }

    /// On, decided [at]: never after a later Off.
    static func turnOn(_ uid: uid_t, at: UInt64) -> Bool {
        guard choices.turnOn(uid, at: at) else { return false }
        PacketTunnelProvider.armFiles()
        return true
    }

    /// Off, a sign-out, a reset or another node: the choice reads off at once, the gate closes (unless another user's
    /// engine runs, whose gate isn't this one's to close), and only then is anything deleted. An On accepted meanwhile
    /// keeps its choice and files, and the gate opens for it again. False: the choice couldn't be taken off disk.
    @discardableResult
    static func turnOff(_ uid: uid_t, at: UInt64 = DispatchTime.now().uptimeNanoseconds) -> Bool {
        // The job asks the choice again before each chunk; this ends one that waits.
        defer { if !choices.isOn(uid) { sends.cancel(uid) } }
        let gone = choices.off(uid, at: at, close: { shut(uid) }, delete: {
            purge(uid)
            counting.withLock { _ in _ = PacketTunnelProvider.vault.write(removed(uid), nil) }
        })
        guard let gone else {
            PacketTunnelProvider.armFiles()
            return true
        }
        return gone
    }

    /// Shut for [uid]: not another user's running engine.
    private static func shut(_ uid: uid_t) {
        if let owner = PacketTunnelProvider.owner, owner != uid {} else { close() }
    }

    /// The engine reports the node with the sealed identity [identity]: a choice made for another node goes, with its files.
    static func noting(_ uid: uid_t, identity: String) {
        if !choices.noting(uid, identity: identity) { turnOff(uid) }
    }

    private static func purge(_ uid: uid_t) {
        if !inbox(uid).purge() { Log.error("files: the inbox couldn't be emptied") }
    }
}

/// The name of the device a finished file came from, as the engine's own list of its inbox has it; "" when it doesn't
/// say in time.
private final class SenderLookup: NSObject, LibboxTaildropInboxHandlerProtocol, @unchecked Sendable {
    private let answered = DispatchSemaphore(value: 0)
    private let names = Mutex<[String: String]>([:])

    static func sender(of name: String) -> String {
        guard let client = LibboxNewStandaloneCommandClient() else { return "" }
        defer { try? client.disconnect() }
        let lookup = SenderLookup()
        guard let subscription = try? client.subscribeTaildropInbox("home-ts", handler: lookup) else { return "" }
        _ = lookup.answered.wait(timeout: .now() + 2)
        try? subscription.close()
        return lookup.names.withLock { $0[name] ?? "" }
    }

    func onInboxUpdate(_ inbox: LibboxTaildropInbox?) {
        guard let files = inbox?.files() else { return }
        var found: [String: String] = [:]
        while files.hasNext() { if let f = files.next() { found[f.name] = f.senderName } }
        names.withLock { $0 = found }
        answered.signal()
    }

    func onError(_ message: String?) { answered.signal() }
}

/// libbox as a `SendWire`: one standalone command client per send.
private final class LibboxSendWire: Taildrop.SendWire, @unchecked Sendable {
    private let client: LibboxCommandClient

    init?() {
        guard let client = LibboxNewStandaloneCommandClient() else { return nil }
        self.client = client
    }

    func open(peer: String, files: [(name: String, size: Int64)],
              events: @escaping @Sendable (Taildrop.SendEvent) -> Void) throws -> any Taildrop.SendSession {
        guard let options = LibboxNewTaildropSendOptions() else { throw Fail("no options") }
        options.endpointTag = "home-ts"
        options.peerStableID = peer
        for file in files { options.addFile(file.name, size: file.size) }
        return LibboxSendSession(try client.sendTaildropFiles(options, handler: Handler(events)))
    }

    func disconnect() { try? client.disconnect() }

    private final class Handler: NSObject, LibboxTaildropSendHandlerProtocol, @unchecked Sendable {
        private let events: @Sendable (Taildrop.SendEvent) -> Void
        init(_ events: @escaping @Sendable (Taildrop.SendEvent) -> Void) { self.events = events }
        func onProgress(_ fileIndex: Int32, sentBytes: Int64) { events(.progress(file: Int(fileIndex), sent: sentBytes)) }
        func onFileCompleted(_ fileIndex: Int32, sentBytes: Int64) { events(.completed(file: Int(fileIndex))) }
        // The message is the other device's or the engine's own: it can name a file, so it is never kept.
        func onFinish(_ errorMessage: String?) { events(.finished(ok: errorMessage?.isEmpty ?? true)) }
    }
}

private final class LibboxSendSession: Taildrop.SendSession, @unchecked Sendable {
    private let session: LibboxTaildropSendSession
    init(_ session: LibboxTaildropSendSession) { self.session = session }
    func write(_ data: Data) throws { try session.writeChunk(data) }
    func finishFile() throws { try session.finishFile() }
    func close() { try? session.close() }
}

/// Which devices Tailscale lists now, and which of them take files; nil when it doesn't say in time.
private final class TargetLookup: NSObject, LibboxTailscaleStatusHandlerProtocol, @unchecked Sendable {
    typealias Directory = (senderID: String?, devices: [Taildrop.SendTarget])
    private let answered = DispatchSemaphore(value: 0)
    private let found = Mutex<Directory?>(nil)

    static func directory() -> Directory? {
        guard let client = LibboxNewStandaloneCommandClient() else { return nil }
        defer { try? client.disconnect() }
        let lookup = TargetLookup()
        guard let subscription = try? client.subscribeTailscaleStatus(lookup) else { return nil }
        _ = lookup.answered.wait(timeout: .now() + 3)
        try? subscription.close()
        return lookup.found.withLock { $0 }
    }

    func onStatusUpdate(_ status: LibboxTailscaleStatusUpdate?) {
        defer { answered.signal() }
        guard let endpoints = status?.endpoints(), endpoints.hasNext(), let endpoint = endpoints.next(),
              endpoint.backendState == "Running", let groups = endpoint.userGroups() else { return }
        var devices: [Taildrop.SendTarget] = []
        while groups.hasNext() {
            guard let peers = groups.next()?.peers() else { continue }
            while peers.hasNext() {
                if let p = peers.next() { devices.append(.init(id: p.stableID, online: p.online, canReceive: p.canReceiveFiles)) }
            }
        }
        let senderID = endpoint.self_?.stableID
        found.withLock { $0 = (senderID?.isEmpty == false ? senderID : nil, devices) }
    }

    func onError(_: String?) { answered.signal() }
}
