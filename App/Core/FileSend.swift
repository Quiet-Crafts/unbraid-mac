import Darwin
import Foundation

/// "Send and receive files" as the app says it: which files can go, what a send shows, and every word about it. The
/// extension decides who may send (`Taildrop.refusal`) and does it (`Taildrop.SendJob`).
nonisolated enum FileSend {
    // MARK: - The files

    enum Problem: Error, Equatable {
        case folder, unreadable, tooMany

        var words: Words {
            switch self {
            case .folder: Words(title: "Folders can't be sent", detail: "Compress the folder in Finder, then send the compressed file.")
            case .unreadable: Words(title: FileSend.failed.title, detail: "unbraid can't open one of them.")
            case .tooMany: Words(title: FileSend.failed.title, detail: "Send up to \(Taildrop.sendLimit) files at a time.")
            }
        }
    }

    /// Opens each file as the user, read-only. All of them, or none and why. A pipe is never waited for.
    static func open(_ urls: [URL]) -> Result<[Taildrop.SendFile], Problem> {
        guard !urls.isEmpty else { return .failure(.unreadable) }
        guard urls.count <= Taildrop.sendLimit else { return .failure(.tooMany) }
        var files: [Taildrop.SendFile] = []
        for url in urls {
            let fd = url.isFileURL ? Darwin.open(url.path, O_RDONLY | O_NONBLOCK | O_CLOEXEC) : -1
            guard fd >= 0 else { return .failure(.unreadable) }
            let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
            var info = stat()
            guard fstat(fd, &info) == 0 else { return .failure(.unreadable) }
            guard info.st_mode & S_IFMT == S_IFREG else { return .failure(info.st_mode & S_IFMT == S_IFDIR ? .folder : .unreadable) }
            files.append(.init(handle: handle, name: Taildrop.sendName(url.lastPathComponent), size: Int64(info.st_size)))
        }
        return .success(files)
    }

    // MARK: - One send, as shown

    struct Words: Equatable, Sendable {
        var title: String
        var detail: String? = nil
    }

    static let failed = Words(title: "Couldn't send the files", detail: "Check that the other device is on and accepts files.")

    struct Send: Equatable, Sendable {
        /// The device's stable id and name.
        var peer: String
        var device: String
        /// The first file's name, and how many there are.
        var first: String
        var count: Int
        var state = Taildrop.SendState(total: 0)

        var running: Bool { state.end == nil }
        private var files: String { count > 1 ? "\(first) and \(count - 1) more" : first }
        var percent: Int? {
            guard state.total > 0 else { return nil }
            return Int((Double(min(max(state.sent, 0), state.total)) / Double(state.total) * 100).rounded(.down))
        }
        /// In the device's sheet.
        var progress: String { percent.map { "Sending \(files) · \($0)%" } ?? "Sending \(files)" }
        /// In the menu bar panel.
        var line: String { "Sending \(files) to \(device)" }
        var spoken: String { percent.map { "Sending to \(device), \($0) percent" } ?? "Sending to \(device)" }
        var busy: String { "Already sending to \(device). Wait for it to finish, or cancel it." }

        var ending: Words? {
            switch state.end {
            case nil: nil
            case .sent: Words(title: "Sent \(files) to \(device)")
            case .cancelled: Words(title: "Sending cancelled")
            case .stopped: Words(title: "Sending stopped", detail: "Part or all of it may already have reached the other device.")
            case .failed: FileSend.failed
            }
        }
    }

    /// The one send and what the screens show of it. Every change is one event; an end nobody watches is a notice.
    struct Board: Equatable, Sendable {
        /// Running, or ended and still shown by the sheet of its device.
        private(set) var send: Send?
        /// Why the files chosen for a device didn't start.
        private(set) var problem: (peer: String, words: Words)?
        /// The device whose sheet is open.
        private(set) var watching: String?
        /// Counts sends: an answer for an earlier one changes nothing.
        private(set) var number = 0

        static func == (a: Board, b: Board) -> Bool {
            a.send == b.send && a.watching == b.watching && a.number == b.number
                && a.problem?.peer == b.problem?.peer && a.problem?.words == b.problem?.words
        }

        var running: Send? { send?.running == true ? send : nil }

        /// A new send, or nil while one runs.
        mutating func begin(peer: String, device: String, first: String, count: Int) -> Int? {
            guard running == nil else { return nil }
            number += 1
            problem = nil
            send = Send(peer: peer, device: device, first: first, count: count)
            return number
        }

        /// What the extension (or the app itself) says about send [n]. The result is the notice to post, when this is an
        /// end that [seen] sheet isn't showing.
        mutating func update(_ n: Int, _ state: Taildrop.SendState, seen: Bool) -> Words? {
            guard n == number, var now = send, now.running else { return nil }
            now.state = state
            send = now
            return now.running ? nil : ended(seen: seen)
        }

        /// Send [n] didn't start: the extension refused it, or the files couldn't be opened.
        mutating func refused(_ n: Int, _ words: Words, seen: Bool) -> Words? {
            guard n == number, let now = send, now.running else { return nil }
            send = nil
            problem = (now.peer, words)
            return seen && watching == now.peer ? nil : words
        }

        /// The connection to the extension went without an end being told. [started]: the send ran.
        mutating func lost(_ n: Int, started: Bool, seen: Bool) -> Words? {
            guard n == number, let now = send, now.running else { return nil }
            var state = now.state
            state.end = started ? .stopped : .failed
            return update(n, state, seen: seen)
        }

        private mutating func ended(seen: Bool) -> Words? {
            guard let now = send, let words = now.ending else { return nil }
            let shown = watching == now.peer
            // An end no sheet will show isn't kept for the next one.
            if !shown { send = nil }
            return shown && seen ? nil : words
        }

        mutating func watch(_ peer: String) { watching = peer }

        mutating func unwatch(_ peer: String) {
            guard watching == peer else { return }
            watching = nil
            if send?.peer == peer, send?.running == false { send = nil }
            if problem?.peer == peer { problem = nil }
        }
    }

    // MARK: - Screens

    /// Whether files can be sent to a device now. The switch off, not connected, offline, a device that takes none, or
    /// this Mac: nothing is offered.
    static func canSend(choice: Bool, connected: Bool, thisMac: Bool, online: Bool, receives: Bool?) -> Bool {
        choice && connected && !thisMac && online && receives == true
    }

    struct Selection: Sendable {
        let first: String
        let sizes: [Int64]

        var title: String { sizes.count > 1 ? "\(first) and \(sizes.count - 1) more" : first }
        var line: String {
            let total = sizes.reduce(Int64(0)) { sum, size in
                let (value, overflow) = sum.addingReportingOverflow(size)
                return overflow ? Int64.max : value
            }
            let size = total < 1_000 ? "\(total) B" : Units.bytes(total)
            return "\(sizes.count) \(sizes.count == 1 ? "file" : "files") · \(size)"
        }
    }

    struct ShareState: Equatable {
        enum Action { case openMain, openTailscale }

        struct Device: Equatable, Identifiable {
            let reference: TailnetDevices.Reference
            let device: TailnetDevices.Device
            var id: TailnetDevices.Reference { reference }
            var selectable: Bool {
                FileSend.canSend(choice: true, connected: true, thisMac: false,
                                 online: device.online, receives: device.canReceiveFiles)
            }
            var status: String { !device.online ? "Offline" : selectable ? "Online" : "Doesn't accept files" }
        }

        var devices: [Device] = []
        var message: String?
        var action: Action?

        init(access: TailnetDevices.Access, session: TailnetDevices.Session?, choice: Bool, canShare: Bool?, running: String?) {
            if let running {
                message = "Sending files to \(running). Wait until it's done."
            } else if access.phase != .on {
                message = access.phase == .paused ? "Resume unbraid to send files." : "Turn on unbraid to send files."
                action = .openMain
            } else if !access.eligible || access.status == .signInNeeded || access.status == .awaitingApproval ||
                        (access.status != .connected && !access.enrolled) {
                message = "Sign in to Tailscale to send files."
                action = .openTailscale
            } else if !access.routed {
                message = "Turn on Reach your tailnet to send files."
                action = .openTailscale
            } else if !choice {
                message = "Turn on Send and receive files to send files."
                action = .openTailscale
            } else if canShare == false {
                message = "Send Files is off for this device. Turn on Send Files in your Tailscale admin console."
            } else if session == nil {
                message = "Getting your devices…"
            } else {
                if let session, session.devices.me != nil {
                    devices = TailnetDevices(session).groups.flatMap(\.rows).map {
                        Device(reference: $0.reference, device: $0.device)
                    }.sorted { a, b in
                        if a.selectable != b.selectable { return a.selectable }
                        let first = a.device.name.lowercased(), second = b.device.name.lowercased()
                        return first == second ? a.device.id < b.device.id : first < second
                    }
                }
                if !devices.contains(where: \.selectable) {
                    devices = []
                    message = "None of your devices can receive files right now."
                }
            }
        }
    }

    /// What a device's sheet shows about files.
    struct Sheet {
        var canSend: Bool
        /// The send to this device, running or just ended.
        var send: Send?
        /// The line while another device is being sent to.
        var busy: String?
        var problem: Words?
        var choose: () -> Void
        var cancel: () -> Void
        var appear: () -> Void = {}
        var disappear: () -> Void = {}

        init(board: Board, peer: String, canSend: Bool, choose: @escaping () -> Void, cancel: @escaping () -> Void) {
            self.canSend = canSend
            (self.choose, self.cancel) = (choose, cancel)
            send = board.send.flatMap { $0.peer == peer ? $0 : nil }
            busy = canSend ? board.running.flatMap { $0.peer == peer ? nil : $0.busy } : nil
            problem = board.problem.flatMap { $0.peer == peer ? $0.words : nil }
        }

        var sending: Bool { send?.running == true }
    }

    /// The switch's row on the Tailscale page, while signed in.
    struct Switch: Equatable {
        var on = false
        var enabled = false
        var caption: String
        var tryAgain = false

        /// [exitNode]: an exit node is in use. [shareOff]: the tailnet doesn't let this Mac send files.
        static func row(reach: Bool, exitNode: Bool, choice: Bool, saving: Bool?, failed: Bool, shareOff: Bool) -> Switch {
            guard reach else {
                return Switch(caption: exitNode ? "Off while Reach your tailnet is off. An exit node alone does not turn this on."
                    : "Off while Reach your tailnet is off.")
            }
            let on = choice || saving == true
            let caption = failed ? "Couldn't save this choice. Try again."
                : on && shareOff ? "On · Send Files is off for this device. Turn on Send Files in your Tailscale admin console."
                : on ? "On · files other devices send arrive in Downloads"
                : "Send and receive files with your other devices"
            return Switch(on: on, enabled: saving == nil, caption: caption, tryAgain: failed)
        }
    }
}
