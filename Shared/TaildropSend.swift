import Darwin
import Foundation
import Synchronization

/// Sending files (Taildrop), decided in the extension: who may send what to whom, and one send at a time. The app opens
/// each file as the user and passes the open handle; nothing here ever opens a path.
nonisolated extension Taildrop {
    /// Files in one send: each is an open handle in both processes.
    static let sendLimit = 100

    /// Why a send isn't started. None of them reads a file or calls the engine.
    enum SendRefusal: String, Error { case off, notRunning, noTarget, badFiles, busy }

    /// How a send ended. `cancelled`: stopped before anything went. `stopped`: part or all of it may have arrived.
    enum SendEnd: String, Codable, Sendable { case sent, failed, cancelled, stopped }

    /// What the app is told: bytes of all the files together, and the end once there is one. Never a name.
    struct SendState: Codable, Equatable, Sendable {
        var sent: Int64 = 0
        var total: Int64
        var end: SendEnd? = nil
    }

    /// One chosen file: an open read-only handle, the name the other device sees and the size the app saw.
    struct SendFile: Sendable {
        var handle: FileHandle
        var name: String
        var size: Int64
    }

    /// A device as Tailscale lists it now.
    struct SendTarget: Equatable, Sendable {
        var id: String
        var online: Bool
        var canReceive: Bool
    }

    /// A name a device's folder can hold and nothing that disguises what it is, as Android judges it.
    static func nameOK(_ name: String) -> Bool {
        !name.isEmpty && name.utf8.count <= 255 && name != "." && name != ".."
            && name == name.trimmingCharacters(in: .whitespacesAndNewlines)
            && !name.unicodeScalars.contains { $0 == "/" || $0 == "\\" || disguising($0) }
            && ![partialSuffix, markerSuffix].contains { name.lowercased().hasSuffix($0) }
    }

    /// The nearest name `nameOK` takes, for a file the user chose; "file" when nothing is left. A long one is cut before
    /// its extension: the device that receives it adds its own ending while the file is on its way.
    static func sendName(_ raw: String) -> String {
        var clean = ""
        for scalar in raw.unicodeScalars.prefix(1024) {
            clean += scalar == "/" || scalar == "\\" || disguising(scalar) ? "_" : String(scalar)
        }
        var (stem, end) = sendNameParts(clean.trimmingCharacters(in: .whitespacesAndNewlines))
        while !stem.isEmpty, stem.utf8.count + end.utf8.count > 200 { stem.removeLast() }
        var out = (stem + end).trimmingCharacters(in: .whitespacesAndNewlines)
        if [partialSuffix, markerSuffix].contains(where: { out.lowercased().hasSuffix($0) }) { out += "_" }
        return nameOK(out) ? out : "file"
    }

    private static func sendNameParts(_ name: String) -> (String, String) {
        guard let dot = name.lastIndex(of: "."), dot != name.startIndex, name[dot...].utf8.count <= 32 else { return (name, "") }
        return (String(name[..<dot]), String(name[dot...]))
    }

    /// The recipient appends the sender ID and `.partial` while a file is on its way.
    static func sendNames(_ names: [String], senderID: String) throws -> [String] {
        let limit = min(200, 255 - ".\(senderID)\(partialSuffix)".utf8.count)
        var used: Set<String> = []
        return try names.map { name in
            var (stem, ext) = sendNameParts(name)
            var number = 1
            while true {
                let suffix = number == 1 ? "" : " (\(number))"
                while !stem.isEmpty, stem.utf8.count + suffix.utf8.count + ext.utf8.count > limit { stem.removeLast() }
                var candidate = (stem + suffix + ext).trimmingCharacters(in: .whitespacesAndNewlines)
                if candidate.utf8.count > limit || !nameOK(candidate) { candidate = "file" + suffix }
                guard candidate.utf8.count <= limit else { throw SendRefusal.badFiles }
                if used.insert(candidate.lowercased()).inserted { return candidate }
                number += 1
            }
        }
    }

    /// Controls, direction overrides and other invisible marks. The joiners are ordinary in real names and emoji.
    private static func disguising(_ s: Unicode.Scalar) -> Bool {
        switch s.properties.generalCategory {
        case .control, .lineSeparator, .paragraphSeparator, .surrogate, .unassigned: true
        case .format: s.value != 0x200C && s.value != 0x200D
        default: false
        }
    }

    /// A plain file of the size the app said: never a folder, a pipe or a device.
    static func plain(_ file: SendFile) -> Bool {
        var info = stat()
        return fstat(file.handle.fileDescriptor, &info) == 0 && info.st_mode & S_IFMT == S_IFREG && info.st_size == file.size
    }

    /// Whether [uid] may start a send now. `owner` and `engine` are the running engine's (nil: none, or halfway through a
    /// start or reload), `devices` Tailscale's own list (nil: it didn't say).
    static func refusal(uid: uid_t, owner: uid_t?, engine: Int?, choice: State,
                        peer: String, devices: [SendTarget]?, files: [SendFile]) -> SendRefusal? {
        guard case .on = choice else { return .off }
        guard owner == uid, engine != nil else { return .notRunning }
        guard !peer.isEmpty, devices?.contains(where: { $0.id == peer && $0.online && $0.canReceive }) == true else { return .noTarget }
        guard !files.isEmpty, files.count <= sendLimit, files.allSatisfy({ nameOK($0.name) && plain($0) }) else { return .badFiles }
        return nil
    }

    // MARK: - The send

    /// What the engine reports about a send, on its own thread. `ok` is false when the other side or the engine failed it.
    enum SendEvent: Sendable { case progress(file: Int, sent: Int64), completed(file: Int), finished(ok: Bool) }

    /// The engine's side of one send (libbox in the extension, a fake in tests). Every call may block.
    protocol SendWire: AnyObject, Sendable {
        func open(peer: String, files: [(name: String, size: Int64)], events: @escaping @Sendable (SendEvent) -> Void) throws -> any SendSession
        /// Lets the engine connection go: all that frees an `open` that hangs.
        func disconnect()
    }

    protocol SendSession: AnyObject, Sendable {
        func write(_ data: Data) throws
        func finishFile() throws
        /// Waits for the engine's event thread: never called from it.
        func close()
    }

    /// One send, on its own thread. Whoever ends it first (the other device, Cancel, a retirement, the time limit) wins.
    /// `lock` is memory only: no read, write or close happens under it, so ending never waits for a stalled device.
    final class SendJob: @unchecked Sendable {
        let uid: uid_t
        private let peer: String
        private let senderID: String
        private let files: [SendFile]
        private let wire: any SendWire
        /// The choice, the owner and the engine it was admitted under, asked again before every chunk.
        private let valid: @Sendable () -> Bool
        private let report: @Sendable (SendState) -> Void
        private let stall: TimeInterval
        private let chunk: Int

        private let lock = NSCondition()
        private var state: SendState
        private var session: (any SendSession)?
        /// A byte or a whole file has been handed to the engine: a stop can't promise that nothing arrived.
        private var wrote = false
        private var written = 0
        private var completed: Set<Int> = []
        private var finished = false
        private var last = ContinuousClock.now

        init(uid: uid_t, peer: String, senderID: String, files: [SendFile], wire: any SendWire, chunk: Int = 16_320, stall: TimeInterval = 60,
             valid: @escaping @Sendable () -> Bool, report: @escaping @Sendable (SendState) -> Void) {
            (self.uid, self.peer, self.files, self.wire) = (uid, peer, files, wire)
            self.senderID = senderID
            (self.chunk, self.stall, self.valid, self.report) = (chunk, stall, valid, report)
            state = SendState(total: files.reduce(0) { $0 + max($1.size, 0) })
        }

        var isOver: Bool { locked { state.end != nil } }

        func start() {
            Thread.detachNewThread { [self] in run() }
            watch()
        }

        /// The user's Cancel, the app going away, Off, sign-out, stop or reload. Returns at once.
        func cancel() { end(.cancelled) }

        private func locked<T>(_ body: () -> T) -> T {
            lock.lock()
            defer { lock.unlock() }
            return body()
        }

        /// `cut`: the transfer was broken off, so what was already handed over may still arrive.
        private func end(_ why: SendEnd, cut: Bool = true, unlessSince: Duration? = nil) {
            let closing: (any SendSession)?
            lock.lock()
            // The time limit is judged under the same lock that progress takes: fresh progress wins.
            guard state.end == nil, unlessSince.map({ ContinuousClock.now - last >= $0 }) ?? true else { return lock.unlock() }
            let how = why == .sent || !cut || !wrote ? why : .stopped
            state.end = how
            if how == .sent { state.sent = state.total }
            closing = session
            session = nil
            // Under the lock, so no progress can be told after the end.
            report(state)
            lock.broadcast()
            lock.unlock()
            // Closing waits for the engine: on a thread of its own, never the caller's (a stop of the VPN, an XPC queue).
            let wire = wire
            Thread.detachNewThread {
                closing?.close()
                wire.disconnect()
            }
        }

        /// Ends the send when nothing has happened for `stall`, whatever it is stuck in.
        private func watch() {
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + stall / 4) { [weak self] in
                guard let self, !self.isOver else { return }
                self.end(.failed, unlessSince: .seconds(self.stall))
                self.watch()
            }
        }

        private func handle(_ event: SendEvent) {
            lock.lock()
            guard state.end == nil else { return lock.unlock() }
            last = .now
            var early = false
            switch event {
            case .progress(let file, let sent):
                if files.indices.contains(file) {
                    let before = files[..<file].reduce(0) { $0 + $1.size }
                    state.sent = before + min(max(sent, 0), files[file].size)
                    report(state)
                }
            case .completed(let file):
                if files.indices.contains(file) { completed.insert(file) }
            case .finished(let ok):
                // Success before every byte went is a failure however it is put.
                finished = ok && written == files.count && completed.count == files.count
                early = !finished
            }
            lock.broadcast()
            lock.unlock()
            if early { end(.failed) }
        }

        /// The step before the next write: false once the send is over or no longer allowed.
        private func may(writing: Bool) -> Bool {
            guard valid() else { cancel(); return false }
            // Set under the lock that `end` decides under, and never after an end.
            return locked {
                guard state.end == nil else { return false }
                if writing { wrote = true }
                return true
            }
        }

        private func touch() { locked { last = .now } }

        private func run() {
            // Only this thread reads the handles, so only it closes them.
            defer { for file in files { try? file.handle.close() } }
            guard may(writing: false) else { return }
            do {
                let names = try sendNames(files.map(\.name), senderID: senderID)
                let opened = try wire.open(peer: peer, files: Array(zip(names, files.map(\.size)))) { [weak self] in self?.handle($0) }
                let late = locked {
                    if state.end == nil { session = opened; last = .now }
                    return state.end != nil
                }
                if late { return opened.close() }
                guard try stream(into: opened) else { return }
            } catch {
                // Whatever the engine or the other device said is never kept: it can name files.
                return end(.failed)
            }
            // The other device still has to answer. The time limit ends a silent one.
            lock.lock()
            while state.end == nil && !finished { lock.wait() }
            lock.unlock()
            end(.sent)
        }

        /// True once every file was handed to the engine whole. It has ended the send otherwise.
        private func stream(into session: any SendSession) throws -> Bool {
            var buffer = [UInt8](repeating: 0, count: chunk)
            for (index, file) in files.enumerated() {
                var offset: Int64 = 0
                while true {
                    guard may(writing: false) else { return false }
                    let n = buffer.withUnsafeMutableBytes { pread(file.handle.fileDescriptor, $0.baseAddress, $0.count, off_t(offset)) }
                    if n == 0 { break }
                    // Unreadable, or longer than it was: the engine never gets more than was declared.
                    guard n > 0, offset + Int64(n) <= file.size else { end(.failed, cut: false); return false }
                    guard may(writing: true) else { return false }
                    try session.write(Data(buffer[0..<n]))
                    offset += Int64(n)
                    touch()
                }
                guard offset == file.size else { end(.failed, cut: false); return false }
                guard may(writing: true) else { return false }
                // Counted before the engine hears it: its answer may follow at once, on another thread.
                locked { written = index + 1 }
                try session.finishFile()
                touch()
            }
            return true
        }
    }

    /// One send at a time for the whole engine.
    final class SendSlot: Sendable {
        private let job = Mutex<SendJob?>(nil)

        /// False while another send runs.
        func take(_ new: SendJob) -> Bool {
            job.withLock { now in
                guard now?.isOver ?? true else { return false }
                now = new
                return true
            }
        }

        /// Ends the send of [uid], or whoever's it is (the engine it runs through is going).
        func cancel(_ uid: uid_t? = nil) {
            let now = job.withLock { $0 }
            if let now, uid == nil || now.uid == uid { now.cancel() }
        }
    }
}
