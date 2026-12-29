import AppKit
import Foundation
import Observation
import SwiftUI
import Synchronization

/// "Send and receive files" in the app: the choice the extension has saved, Off, and received files saved into this
/// user's Downloads. The extension keeps the choice and opens the engine's gate by itself; this tells it, asks the engine
/// configuration to take files (`Compiler.Input.taildrop`), and takes finished files one at a time (`FileSave`).
/// It also holds the one send the screens show (`FileSend.Board`): the extension does the sending.
@MainActor @Observable
final class FilesControl {
    static let shared = FilesControl()

    /// The saved choice as the extension last told it.
    private(set) var choice = false
    /// A change under way: true turning on, false turning off. Off is shown only once the extension answered.
    private(set) var saving: Bool?
    private(set) var failed = false
    /// False while Tailscale says this Mac may not send files.
    private(set) var canShareFiles: Bool?

    /// The one send and what the sheet and the menu bar panel show of it.
    private(set) var board = FileSend.Board()
    /// The connection the running send lasts as long as, and whether the extension has started it.
    @ObservationIgnored private var sending: (stream: EngineLink.Stream?, started: Bool, finished: ((Bool) -> Void)?) =
        (nil, false, nil)

    /// Counts the taps on Off, so an On answered late changes nothing.
    @ObservationIgnored private var offs = 0
    /// The same count, read by a copy under way off the main actor: it stops.
    private let stops = Stops()
    @ObservationIgnored private var receiving: Task<Void, Never>?
    @ObservationIgnored private lazy var changes = ChangeObserver(read: { [weak self] in
        let store = Store.shared
        _ = (self?.choice, self?.saving, store.setup, store.setupStandIn, Connection.shared.state.phase)
    }, reconcile: { [weak self] in self?.reconcile() })

    private let defaults = UserDefaults.standard
    /// An Off the extension hasn't confirmed: asked again until it has.
    private var owesOff: Bool {
        get { defaults.bool(forKey: "filesOffOwed") }
        set { defaults.set(newValue, forKey: "filesOffOwed") }
    }
    /// The control server and key the choice was made under.
    private var marker: Inbound.Marker? {
        get { defaults.data(forKey: "filesMarker").flatMap { try? JSONDecoder().decode(Inbound.Marker.self, from: $0) } }
        set { defaults.set(newValue.flatMap { try? JSONEncoder().encode($0) }, forKey: "filesMarker") }
    }

    private init() {
        // A hint for the first connect after a launch, before the extension has answered: the extension takes the option
        // out of a configuration when it hasn't saved the choice (`ConfigVet.taildrop`).
        choice = defaults.bool(forKey: "filesOn")
    }

    func start() {
        changes.start()
        Task { await load() }
    }

    /// Whether the engine configuration for [setup] takes files: never while off or with Reach your tailnet off.
    func receives(_ setup: Setup) -> Bool { choice && setup.home.tailscale }

    private func take(_ on: Bool) {
        let on = on && !owesOff
        if choice != on { choice = on }
        defaults.set(on, forKey: "filesOn")
    }

    func load() async {
        if owesOff { return await turnOff().value }
        let before = offs
        let reply: [String: String]? = await EngineLink.call { $0.files(reply: $1) }
        guard let reply, before == offs, saving == nil else { return }
        take(reply["on"] == "1")
    }

    /// Needs Reach your tailnet: an exit node alone never sends or receives.
    func turnOn() async {
        let home = Store.shared.setup.home
        guard home.tailscale, saving == nil else { return }
        let at = DispatchTime.now().uptimeNanoseconds, before = offs
        (saving, failed, owesOff) = (true, false, false)
        marker = Inbound.Marker(home)
        let reply: [String: String]? = await EngineLink.call { $0.setFiles(true, at: at, reply: $1) }
        guard before == offs else { return }
        saving = nil
        guard reply?["result"] == "ok" else {
            // Whatever it saved is taken back.
            await turnOff().value
            failed = true
            return
        }
        take(true)
    }

    /// Off counts at the tap; the extension closes its gate and deletes what wasn't moved before it answers.
    @discardableResult
    func turnOff() -> Task<Void, Never> {
        offs += 1
        stops.count.withLock { $0 += 1 }
        // The extension ends a send it runs; one whose files are still being opened ends here.
        if board.running != nil, sending.stream == nil { cancelSend() }
        owesOff = true
        (saving, choice) = (false, false)
        defaults.set(false, forKey: "filesOn")
        let at = DispatchTime.now().uptimeNanoseconds, mine = offs
        return Task {
            let reply: [String: String]? = await EngineLink.call { $0.setFiles(false, at: at, reply: $1) }
            guard mine == offs else { return }
            saving = nil
            failed = reply?["result"] != "ok"
            if !failed { owesOff = false }
        }
    }

    /// Reach your tailnet off, a sign-out, another server or key, a new sign-in: the choice goes.
    func clear() {
        marker = nil
        guard choice || saving == true else { return }
        turnOff()
    }

    /// The extension's word, with Tailscale's state.
    func report(on: Bool?, canShare: Bool?) {
        if saving == nil, let on { take(on) }
        if canShareFiles != canShare { canShareFiles = canShare }
    }

    private func reconcile() {
        let store = Store.shared
        // Never on a stand-in for a setup that can't be read now: the files stay.
        if choice, !store.setupStandIn, marker?.holds(store.setup.home) != true { return clear() }
        // Never cancelled and started again beside itself: a copy under way would be taken a second time.
        guard receiving == nil, wantsFiles else { return }
        receiving = Task {
            while wantsFiles {
                await receive()
                try? await Task.sleep(for: .seconds(5))
            }
            receiving = nil
        }
    }

    private var wantsFiles: Bool { choice && Connection.shared.state.phase == .on }

    // MARK: Receiving

    private var memory: ReceiveMemory {
        get { defaults.data(forKey: "filesReceived").flatMap { try? JSONDecoder().decode(ReceiveMemory.self, from: $0) } ?? .init() }
        set { defaults.set(try? JSONEncoder().encode(newValue), forKey: "filesReceived") }
    }

    /// Takes what the extension has finished, one at a time, until there is nothing more it can save now.
    private func receive() async {
        var skip: Set<String> = []
        let mine = offs, stops = self.stops
        while wantsFiles, mine == offs, skip.count < 100 {
            let asked = Array(skip)
            let offer: Offer? = await EngineLink.call(timeout: 30) { proxy, reply in
                proxy.nextFile(asked) { reply(Offer(file: $0, info: $1)) }
            }
            guard let offer, choice, mine == offs else { return }
            if let lost = offer.info["removed"].flatMap(Int.init), lost > 0 { notify(.removed(lost)) }
            guard let file = offer.file, let id = offer.info["id"], let name = offer.info["name"],
                  let size = offer.info["size"].flatMap(Int64.init), !skip.contains(id) else { return }
            if memory.already(id) {
                if await confirm(id) { continue } else { return }
            }
            let result = await Task.detached(priority: .utility) {
                let downloads = URL.downloadsDirectory
                FileSave.sweep(downloads)
                return FileSave.save(file, name: name, size: size, into: downloads) { stops.count.withLock { $0 != mine } }
            }.value
            var remembered = memory
            let next = remembered.after(result, id: id, sender: offer.info["sender"] ?? "")
            // Kept before anything else: a quit from here on never writes the file a second time.
            memory = remembered
            if let notice = next.notice { notify(notice) }
            if next.stop { return }
            if next.skip { skip.insert(id) }
            if next.confirm, !(await confirm(id)) { return }
        }
    }

    private func confirm(_ id: String) async -> Bool {
        let done: Bool? = await EngineLink.call { $0.fileSaved(id, reply: $1) }
        return done == true
    }

    private func notify(_ notice: ReceiveNotice) { Notifier.post(title: notice.title, body: notice.body) }

    // MARK: Sending

    /// The files are opened here, as the user. Nothing while another send runs: the sheet says so.
    func send(_ urls: [URL], to peer: String, device: String,
              stillAllowed: (() -> Bool)? = nil, finished: ((Bool) -> Void)? = nil) {
        guard choice, let first = urls.first,
              let number = board.begin(peer: peer, device: device, first: first.lastPathComponent, count: urls.count) else {
            finished?(false)
            return
        }
        sending = (nil, false, finished)
        Task {
            let opened = await Task.detached(priority: .userInitiated) { FileSend.open(urls) }.value
            guard board.number == number, board.running != nil else { return }
            switch opened {
            case .failure(let problem): finish(board.refused(number, problem.words, seen: sheetSeen))
            case .success(let files):
                guard stillAllowed?() ?? true else { return finish(board.refused(number, FileSend.failed, seen: sheetSeen)) }
                start(number, files, peer)
            }
        }
    }

    private func start(_ number: Int, _ files: [Taildrop.SendFile], _ peer: String) {
        let events = FileEvents { [weak self] state in self?.sent(number, state) }
        sending.stream = EngineLink.subscribe(events, lost: { [weak self] in
            DispatchQueue.main.async { MainActor.assumeIsolated { self?.sendLost(number) } }
        }) { proxy, done in
            proxy.sendFiles(files.map(\.handle), names: files.map(\.name), sizes: files.map(\.size), peer: peer) { [weak self] answer in
                // Before `done`, on the same queue: a refusal is told before the connection is seen to end.
                DispatchQueue.main.async { MainActor.assumeIsolated { self?.answered(number, answer) } }
                done(answer == "ok")
            }
        }
    }

    private func answered(_ number: Int, _ answer: String) {
        guard board.number == number, board.running != nil else { return }
        if answer == "ok" { sending.started = true } else { finish(board.refused(number, FileSend.failed, seen: sheetSeen)) }
    }

    private func sent(_ number: Int, _ state: Taildrop.SendState) {
        guard board.number == number, board.running != nil else { return }
        let notice = board.update(number, state, seen: sheetSeen)
        if state.end != nil {
            finish(notice, sent: state.end == .sent)
        }
    }

    private func sendLost(_ number: Int) {
        guard board.number == number, board.running != nil else { return }
        finish(board.lost(number, started: sending.started, seen: sheetSeen))
    }

    /// The end of a send: said once, by the sheet that shows it or else by a notification.
    private func finish(_ notice: FileSend.Words?, sent: Bool = false) {
        let finished = sending.finished
        sending.stream?.close()
        sending = (nil, false, nil)
        finished?(sent)
        if let notice {
            Notifier.post(title: notice.title, body: notice.detail ?? "")
        } else if let words = board.send?.ending ?? board.problem?.words {
            AccessibilityNotification.Announcement(words.title).post()
        }
    }

    func cancelSend() {
        guard let send = board.running else { return }
        let number = board.number
        guard let stream = sending.stream else {
            // The files are still being opened: nothing has been asked of the extension.
            var state = send.state
            state.end = .cancelled
            return finish(board.update(number, state, seen: sheetSeen))
        }
        // Over the send's own connection, so it can't overtake the start or reach a later send. Only the extension knows
        // whether anything went: its end comes as an event. None in time: dropping the connection ends it too.
        sending.started = true
        stream.tell { $0.cancelFileSend { _ in } }
        Task {
            try? await Task.sleep(for: .seconds(5))
            sendLost(number)
        }
    }

    private var sheetSeen: Bool { NSApp.isActive && NSApp.windows.contains { $0.isSheet && $0.isVisible } }
    func watch(_ peer: String) { board.watch(peer) }
    func unwatch(_ peer: String) { board.unwatch(peer) }

    /// Several files, chosen for one device.
    func choose(for peer: String, device: String) {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = true
        panel.canChooseDirectories = false
        panel.message = "Send files to \(device)"
        panel.prompt = "Send"
        panel.begin { [weak self] answer in
            MainActor.assumeIsolated {
                guard answer == .OK, !panel.urls.isEmpty else { return }
                self?.send(panel.urls, to: peer, device: device)
            }
        }
    }

    private final class FileEvents: NSObject, EngineEventsProtocol, Sendable {
        private let event: @MainActor @Sendable (Taildrop.SendState) -> Void
        nonisolated init(_ event: @escaping @MainActor @Sendable (Taildrop.SendState) -> Void) { self.event = event }
        nonisolated func fileSend(_ data: Data) {
            guard let state = try? JSONDecoder().decode(Taildrop.SendState.self, from: data) else { return }
            DispatchQueue.main.async { MainActor.assumeIsolated { self.event(state) } }
        }
        nonisolated func connectionEvents(_ data: Data) {}
        nonisolated func status() {}
        nonisolated func logs(_ lines: [String]) {}
        nonisolated func tailscale(_ data: Data) {}
        nonisolated func lost() {}
    }

    private final class Stops: Sendable { let count = Mutex(0) }
    private nonisolated struct Offer: Sendable {
        var file: FileHandle?
        var info: [String: String]
    }
}
