import CryptoKit
import Foundation
import Synchronization

/// "Send and receive files" (Tailscale's Taildrop): the rules the app and the tunnel extension share. The extension
/// keeps the choice, per user, sealed beside that user's Tailscale identity, and the process-wide gate that lets the
/// engine take files. The engine's inbox is the extension's own: the app is handed finished files one at a time.
nonisolated enum Taildrop {
    /// Free space a received file never leaves less than, in the engine's inbox and in Downloads (1 GB).
    static let floor: Int64 = 1 << 30
    /// How long a finished file the app couldn't take is kept (and an unfinished one that was left behind).
    static let hold: TimeInterval = 24 * 3600

    // MARK: - The choice

    /// The saved choice: there is one only while the switch is on. `node` is the sealed node identity it was made for,
    /// learnt once Tailscale reports it.
    struct Record: Codable, Equatable, Sendable {
        var node: String?
        var networks: LocalNetworks.Selection?
        var serve: [TailnetServe.Entry]?

        /// The record once the engine reports [identity]; nil when it was made for another node: it goes.
        func noting(node identity: String) -> Record? {
            node == nil || node == identity ? Record(node: identity, networks: networks, serve: serve) : nil
        }
    }

    enum State: Equatable, Sendable {
        case on(Record), off
        /// The store can't be read now: nothing is served, and nothing is deleted on its account.
        case unknown
    }

    /// The saved choices. A later Off always wins over an On, and a choice that couldn't be saved or taken back reads off.
    final class Choices: Sendable {
        private struct Memory {
            var order = Inbound.Order()
            var unremoved: Set<uid_t> = []
        }
        private let memory = Mutex(Memory())
        /// Held around an On, and around an Off's removal and whatever it deletes, so neither lands inside the other.
        /// Closing the gate never takes it.
        private let deciding = Mutex(())
        private let read: @Sendable (String) throws -> Data?
        private let write: @Sendable (String, Data?) -> Bool
        /// The record name of each user's choice: "files-<uid>" for this one, "exitnode-<uid>" for the exit node.
        private let name: @Sendable (uid_t) -> String

        init(read: @escaping @Sendable (String) throws -> Data?, write: @escaping @Sendable (String, Data?) -> Bool,
             name: @escaping @Sendable (uid_t) -> String = { "files-\($0)" }) {
            (self.read, self.write, self.name) = (read, write, name)
        }

        private func stored(_ uid: uid_t, _ m: Memory) -> State {
            if m.unremoved.contains(uid) { return .off }
            do {
                guard let data = try read(name(uid)) else { return .off }
                guard let record = try? JSONDecoder().decode(Record.self, from: data) else { return .off }
                return .on(record)
            } catch { return .unknown }
        }

        private func store(_ uid: uid_t, _ record: Record) -> Bool {
            guard let data = try? JSONEncoder().encode(record) else { return false }
            return write(name(uid), data)
        }

        func state(_ uid: uid_t) -> State { memory.withLock { stored(uid, $0) } }
        func isOn(_ uid: uid_t) -> Bool { if case .on = state(uid) { true } else { false } }

        /// On, decided at [at] (system uptime): never after a later Off, and only once it is saved.
        func turnOn(_ uid: uid_t, at: UInt64, change: (inout Record) -> Bool = { _ in true }) -> Bool {
            deciding.withLock { _ in
                memory.withLock { m in
                    guard m.order.allows(uid, at: at) else { return false }
                    var record = Record()
                    if case .on(let now) = stored(uid, m) { record = now }
                    guard change(&record), store(uid, record) else { return false }
                    m.order.on(uid, at: at)
                    m.unremoved.remove(uid)
                    return true
                }
            }
        }

        /// Off, decided at [at]. The choice reads off at once and `close` shuts the gate, both without waiting; then the
        /// record goes and `delete` runs. Nil: a later On, accepted before or meanwhile, is the latest word, and nothing
        /// is taken away.
        /// False: the record couldn't be removed, and may be read again after a restart.
        func off(_ uid: uid_t, at: UInt64, close: () -> Void, delete: () -> Void) -> Bool? {
            let latest = memory.withLock { m in
                m.order.off(uid, at: at)
                guard m.order.stands(uid, off: at) else { return false }
                m.unremoved.insert(uid)
                return true
            }
            guard latest else { return nil }
            close()
            return deciding.withLock { _ -> Bool? in
                let removed = memory.withLock { m -> Bool? in
                    guard m.order.stands(uid, off: at) else { return nil }
                    guard write(name(uid), nil) else { m.unremoved.insert(uid); return false }
                    m.unremoved.remove(uid)
                    return true
                }
                if removed != nil { delete() }
                return removed
            }
        }

        /// Runs `delete` only while the choice reads off, with no On in between.
        func whileOff(_ uid: uid_t, delete: () -> Void) {
            deciding.withLock { _ in if state(uid) == .off { delete() } }
        }

        /// The engine reports the node with [identity]. False: the choice was made for another node and is gone.
        func noting(_ uid: uid_t, identity: String) -> Bool {
            memory.withLock { m in
                guard case .on(let record) = stored(uid, m) else { return true }
                guard let next = record.noting(node: identity) else {
                    if !write(name(uid), nil) { m.unremoved.insert(uid) }
                    return false
                }
                if next != record { _ = store(uid, next) }
                return true
            }
        }
    }

    // MARK: - The gate

    /// The engine's process-wide receive gate (off in every new process) behind one lock. Closing is always allowed,
    /// from any thread, and returns once no file can be published any more. Opening takes a ticket before it judges:
    /// any close since then wins.
    final class Gate: Sendable {
        private let epoch = Mutex(0)
        private let set: @Sendable (Bool) -> Void

        init(set: @escaping @Sendable (Bool) -> Void) { self.set = set }

        /// A newer path supersedes a pending reading without closing unchanged routes.
        func renew() -> Int { epoch.withLock { $0 += 1; return $0 } }

        func ticket() -> Int { epoch.withLock { $0 } }

        func close() {
            epoch.withLock { $0 += 1; set(false) }
        }

        @discardableResult
        func open(_ ticket: Int) -> Bool {
            epoch.withLock { now in
                guard now == ticket else { return false }
                set(true)
                return true
            }
        }
    }

    /// Whether the gate may open for [owner]: their engine runs (`engine`, nil halfway through a start or reload), it was
    /// started with a configuration that asks to receive (`compiled`), and their choice is still on.
    static func mayOpen(owner: uid_t?, engine: Int?, compiled: Int?, choice: State) -> Bool {
        guard owner != nil, let engine, compiled == engine, case .on = choice else { return false }
        return true
    }

    /// Who is handed files: only the user whose engine runs, with their choice on.
    static func mayServe(_ uid: uid_t, owner: uid_t?, choice: State) -> Bool {
        guard owner == uid, case .on = choice else { return false }
        return true
    }

    // MARK: - The inbox

    /// The engine's inbox folder of [uid] inside its working folder.
    static func directory(_ uid: uid_t) -> String { "taildrop-\(uid)" }

    static let partialSuffix = ".partial", markerSuffix = ".deleted"

    /// A name the engine could have completed: structure only, not what it looks like (the app cleans it).
    static func structural(_ name: String) -> Bool {
        !name.isEmpty && name != "." && name != ".." && !name.utf8.contains(UInt8(ascii: "/")) && !name.utf8.contains(0)
            && !name.hasSuffix(partialSuffix) && !name.hasSuffix(markerSuffix)
    }

    struct Entry: Equatable, Sendable {
        var name: String
        var size: Int64
        var modified: Date
        var inode: UInt64 = 0

        /// Stands for this very file towards the app, which never names a path. The same file gives the same one.
        var id: String {
            var hash = SHA256()
            hash.update(data: Data(name.utf8))
            hash.update(data: Data("\0\(size)\0\(modified.timeIntervalSince1970)\0\(inode)".utf8))
            return hash.finalize().map { String(format: "%02x", $0) }.joined()
        }
    }

    /// The finished files to offer, the oldest first: plain files that the engine hasn't marked for deletion.
    static func finished(_ files: [Entry], all names: Set<String>) -> [Entry] {
        files.filter { structural($0.name) && !names.contains($0.name + markerSuffix) }
            .sorted { ($0.modified, $0.name) < ($1.modified, $1.name) }
    }

    /// Kept too long: nobody took it (or nobody will finish it) within a day.
    static func expired(_ file: Entry, now: Date) -> Bool { now.timeIntervalSince(file.modified) > hold }

    /// The inbox on disk. Only plain files directly in [directory] are ever read or listed; a link is never followed.
    struct Inbox: Sendable {
        let directory: URL

        /// Every name in the folder, and the plain files among them.
        private func scan() -> (names: Set<String>, files: [Entry]) {
            let names = (try? FileManager.default.contentsOfDirectory(atPath: directory.path)) ?? []
            let files = names.compactMap { name -> Entry? in
                var info = stat()
                guard lstat(directory.appending(path: name).path, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { return nil }
                let time = info.st_mtimespec
                return Entry(name: name, size: Int64(info.st_size),
                             modified: Date(timeIntervalSince1970: Double(time.tv_sec) + Double(time.tv_nsec) / 1e9), inode: UInt64(info.st_ino))
            }
            return (Set(names), files)
        }

        func finished() -> [Entry] {
            let (names, files) = scan()
            return Taildrop.finished(files, all: names)
        }

        /// The first finished file the app hasn't said it can't take now ([skip]).
        func next(skip: Set<String>) -> Entry? { finished().first { !skip.contains($0.id) } }

        /// A read-only handle on [entry], still the same plain file.
        func open(_ entry: Entry) -> FileHandle? {
            let fd = Darwin.open(directory.appending(path: entry.name).path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
            guard fd >= 0 else { return nil }
            var info = stat()
            guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, UInt64(info.st_ino) == entry.inode else {
                Darwin.close(fd)
                return nil
            }
            return FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        }

        /// The app saved the file [id] stands for: our copy goes. A newer file under the same name stays.
        @discardableResult
        func remove(_ id: String) -> Bool {
            guard let entry = finished().first(where: { $0.id == id }) else { return false }
            return unlink(directory.appending(path: entry.name).path) == 0
        }

        /// Everything in the folder, unfinished files too. The folder stays: the engine makes it only when it starts.
        /// True when it is empty.
        @discardableResult
        func purge() -> Bool {
            for name in (try? FileManager.default.contentsOfDirectory(atPath: directory.path)) ?? [] {
                try? FileManager.default.removeItem(at: directory.appending(path: name))
            }
            return ((try? FileManager.default.contentsOfDirectory(atPath: directory.path)) ?? []).isEmpty
        }

        /// Removes what was kept too long, and says how many finished files that lost.
        func expire(now: Date) -> Int {
            let (names, files) = scan()
            var lost = 0
            for file in files where Taildrop.expired(file, now: now) {
                guard unlink(directory.appending(path: file.name).path) == 0 else { continue }
                if Taildrop.structural(file.name), !names.contains(file.name + Taildrop.markerSuffix) { lost += 1 }
            }
            return lost
        }
    }
}
