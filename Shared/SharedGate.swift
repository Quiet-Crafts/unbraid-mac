import Darwin
import Foundation
import Synchronization

/// A stable lock file's identity, pinned from an independently trusted reference, never from a lock attempt.
nonisolated struct SharedLockIdentity: Equatable, Sendable {
    let device: dev_t
    let inode: ino_t

    static let name = "promotion.lock"
    static let mode: mode_t = 0o400

    fileprivate func matches(_ info: stat, ownerUID: uid_t, mode: mode_t = Self.mode) -> Bool {
        info.st_dev == device && info.st_ino == inode && info.st_nlink == 1
            && info.st_uid == ownerUID && (info.st_mode & S_IFMT) == S_IFREG
            && (info.st_mode & 0o7777) == mode
    }
}

/// The result of one attempt at the operation itself. Contention has no evidence or retry authority.
nonisolated enum SharedGateOutcome<Value: Sendable>: Sendable {
    case entered(Value)
    case busy
    case unavailable
    case lost
}

extension SharedGateOutcome: Equatable where Value: Equatable {}

// Lock order is local mutex, fresh file lock, then the protected file operation.
nonisolated enum SharedGate {
    private struct Held {
        let file: URL
        let identity: SharedLockIdentity
        let ownerUID: uid_t
        let mode: mode_t
        let fd: Int32

        var current: Bool {
            SharedGate.matches(file: file, descriptor: fd, identity: identity, ownerUID: ownerUID, mode: mode)
        }
    }

    private static let mutex = Mutex(())
    private static let heldKey = "app.unbraid.promotion-gate"

    static func matches(file: URL, descriptor: Int32, identity: SharedLockIdentity, ownerUID: uid_t,
                        mode: mode_t) -> Bool {
        var opened = stat(), named = stat()
        return fstat(descriptor, &opened) == 0 && identity.matches(opened, ownerUID: ownerUID, mode: mode)
            && lstat(file.path, &named) == 0 && identity.matches(named, ownerUID: ownerUID, mode: mode)
    }

    static func current(file: URL, identity: SharedLockIdentity, ownerUID: uid_t,
                        mode: mode_t = SharedLockIdentity.mode) -> Bool {
        guard let held = Thread.current.threadDictionary[heldKey] as? Held else { return false }
        return held.file == file && held.identity == identity && held.ownerUID == ownerUID
            && held.mode == mode && held.current
    }

    static func run<T: Sendable>(file: URL, identity: SharedLockIdentity, ownerUID: uid_t,
                                _ body: () -> T) -> SharedGateOutcome<T> {
        run(file: file, identity: identity, ownerUID: ownerUID, mode: SharedLockIdentity.mode, writable: false) { _ in
            body()
        }
    }

    static func run<T: Sendable>(file: URL, identity: SharedLockIdentity, ownerUID: uid_t, mode: mode_t,
                                writable: Bool, _ body: (Int32) -> T) -> SharedGateOutcome<T> {
        let thread = Thread.current.threadDictionary
        // A synchronous callback must never reenter, even through a different store.
        guard thread[heldKey] == nil else { return .unavailable }
        return mutex.withLock { _ in
            let access = writable ? O_RDWR : O_RDONLY
            let fd = Darwin.open(file.path, access | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
            guard fd >= 0 else { return .unavailable }
            defer { Darwin.close(fd) }
            let held = Held(file: file, identity: identity, ownerUID: ownerUID, mode: mode, fd: fd)
            // Sidecar is provisioned separately and must never be replaced while it can be used.
            guard held.current else { return .unavailable }
            if flock(fd, LOCK_EX | LOCK_NB) != 0 {
                let failure = errno
                guard (failure == EWOULDBLOCK || failure == EAGAIN), held.current else { return .unavailable }
                return .busy
            }
            guard held.current else { return .unavailable }
            thread[heldKey] = held
            defer { thread.removeObject(forKey: heldKey) }
            let result = body(fd)
            return held.current ? .entered(result) : .lost
        }
    }
}

/// Staging metadata for a proposed promotion, containing identifiers and a SHA-256 digest.
nonisolated struct StagedPromotionRecord: Codable, Equatable, Sendable {
    let storeID: UUID
    let generation: UInt64
    let nonce: UUID
    let setupRevision: UInt64
    let accountIncarnation: UUID
    let groupDigest: Data
}

/// Single-process-owner gate for a staging slot in a private folder. Cross-process callers go through the
/// extension over XPC. The pinned lock and store identity must be provisioned independently.
/// This slot carries no publication authority. A later batch publishes by renaming the sealed config.
nonisolated struct PromotionStagingStore: Sendable {
    static let name = "promotion-staging.json"
    private static let maximumSize = 4096
    // Sealed.sweepTemps matches .tmp files. Only this gate may sweep its .draft files.
    private static let draftPrefix = ".\(name)."
    private static let draftSuffix = ".draft"

    enum Read: Equatable, Sendable {
        case missing
        case record(StagedPromotionRecord)
        case refused
    }

    enum Write: Equatable, Sendable {
        case staged(StagedPromotionRecord)
        case refused
        // The staging rename happened. Read the slot again if durability or exact read-back was unconfirmed.
        case uncertain
    }

    enum WritePoint: Equatable, Sendable {
        case prepared
        case written
    }

    private enum Snapshot: Equatable {
        case missing
        case record(StagedPromotionRecord, Data, SharedLockIdentity)
        case refused

        var outcome: Read {
            switch self {
            case .missing: .missing
            case .record(let record, _, _): .record(record)
            case .refused: .refused
            }
        }
    }

    private let directory: URL
    private let lockIdentity: SharedLockIdentity
    private let storeID: UUID
    private let expectedOwnerUID: uid_t

    init(directory: URL, lockIdentity: SharedLockIdentity, storeID: UUID, expectedOwnerUID: uid_t = geteuid()) {
        self.directory = directory
        self.lockIdentity = lockIdentity
        self.storeID = storeID
        self.expectedOwnerUID = expectedOwnerUID
    }

    func read() -> SharedGateOutcome<Read> {
        SharedGate.run(file: lockFile, identity: lockIdentity, ownerUID: expectedOwnerUID) {
            let folder = openDirectory()
            guard folder >= 0 else { return .refused }
            defer { Darwin.close(folder) }
            return snapshot(in: folder).outcome
        }
    }

    /// Compare the entire predecessor before installing the successor. A missing predecessor is valid only
    /// for the first staging write. Busy, refused, lost and uncertain leave the write unacknowledged.
    func stage(_ next: StagedPromotionRecord, replacing expected: StagedPromotionRecord?) -> SharedGateOutcome<Write> {
        stage(next, replacing: expected, observe: { _ in })
    }

    #if UNBRAID_TESTS
    /// Synchronous cut points for fixture children. No production caller can supply a callback.
    func stage(_ next: StagedPromotionRecord, replacing expected: StagedPromotionRecord?,
               atWritePoint observe: (WritePoint) -> Void) -> SharedGateOutcome<Write> {
        stage(next, replacing: expected, observe: observe)
    }
    #endif

    private var lockFile: URL { directory.appending(path: SharedLockIdentity.name) }
    private var gateCurrent: Bool {
        SharedGate.current(file: lockFile, identity: lockIdentity, ownerUID: expectedOwnerUID)
    }

    private func openDirectory() -> Int32 {
        let fd = Darwin.open(directory.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)
        guard fd >= 0 else { return -1 }
        guard named(SharedLockIdentity.name, in: fd, matches: lockIdentity, mode: SharedLockIdentity.mode) else {
            Darwin.close(fd)
            return -1
        }
        sweepDrafts(in: fd)
        return fd
    }

    private func sweepDrafts(in folder: Int32) {
        // Every writer holds the lock from draft creation through rename, so any draft here is abandoned.
        let fd = fcntl(folder, F_DUPFD_CLOEXEC, 0)
        guard fd >= 0 else { return }
        guard let entries = fdopendir(fd) else {
            Darwin.close(fd)
            return
        }
        defer { closedir(entries) }
        while let entry = readdir(entries) {
            let length = Int(entry.pointee.d_namlen)
            let name = withUnsafeBytes(of: &entry.pointee.d_name) {
                String(decoding: $0.prefix(length), as: UTF8.self)
            }
            guard name.hasPrefix(Self.draftPrefix), name.hasSuffix(Self.draftSuffix),
                  UUID(uuidString: String(name.dropFirst(Self.draftPrefix.count)
                      .dropLast(Self.draftSuffix.count))) != nil else { continue }
            guard gateCurrent else { return }
            var info = stat()
            guard fstatat(folder, name, &info, AT_SYMLINK_NOFOLLOW) == 0,
                  (info.st_mode & S_IFMT) == S_IFREG, info.st_uid == expectedOwnerUID, info.st_nlink == 1 else { continue }
            _ = unlinkat(folder, name, 0)
        }
    }

    private func stage(_ next: StagedPromotionRecord, replacing expected: StagedPromotionRecord?,
                       observe: (WritePoint) -> Void) -> SharedGateOutcome<Write> {
        SharedGate.run(file: lockFile, identity: lockIdentity, ownerUID: expectedOwnerUID) {
            guard next.storeID == storeID, next.groupDigest.count == 32,
                  let bytes = Self.encode(next) else { return .refused }
            let folder = openDirectory()
            guard folder >= 0 else { return .refused }
            defer { Darwin.close(folder) }
            let before = snapshot(in: folder)
            guard permits(next, replacing: expected, before: before) else { return .refused }
            return install(next, bytes: bytes, before: before, in: folder, observe: observe)
        }
    }

    private func permits(_ next: StagedPromotionRecord, replacing expected: StagedPromotionRecord?, before: Snapshot) -> Bool {
        switch before {
        case .missing:
            return expected == nil && next.generation == 0
        case .record(let current, _, _):
            return expected == current && current.generation < .max
                && next.generation == current.generation + 1 && next.nonce != current.nonce
        case .refused:
            return false
        }
    }

    private func install(_ next: StagedPromotionRecord, bytes: Data, before: Snapshot, in folder: Int32,
                         observe: (WritePoint) -> Void) -> Write {
        let draft = "\(Self.draftPrefix)\(UUID().uuidString)\(Self.draftSuffix)"
        let fd = openat(folder, draft, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { return .refused }
        defer {
            Darwin.close(fd)
            unlinkat(folder, draft, 0)
        }

        var info = stat()
        guard fchmod(fd, 0o600) == 0, fstat(fd, &info) == 0,
              Self.write(bytes, to: fd), Self.sync(fd) else { return .refused }
        let installedIdentity = SharedLockIdentity(device: info.st_dev, inode: info.st_ino)
        observe(.prepared)
        // Recheck the named draft and exact predecessor before making the synced bytes visible.
        guard gateCurrent, snapshot(in: folder) == before,
              named(draft, in: folder, matches: installedIdentity, mode: 0o600), gateCurrent else { return .refused }
        let renamed = before == .missing
            ? renameatx_np(folder, draft, folder, Self.name, UInt32(RENAME_EXCL))
            : renameat(folder, draft, folder, Self.name)
        guard renamed == 0 else { return .refused }
        observe(.written)

        guard gateCurrent, Self.sync(folder),
              snapshot(in: folder) == .record(next, bytes, installedIdentity), gateCurrent else { return .uncertain }
        return .staged(next)
    }

    private func snapshot(in folder: Int32) -> Snapshot {
        guard gateCurrent else { return .refused }
        let fd = openat(folder, Self.name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        guard fd >= 0 else { return errno == ENOENT ? .missing : .refused }
        defer { Darwin.close(fd) }

        var info = stat()
        guard fstat(fd, &info) == 0, (1...off_t(Self.maximumSize)).contains(info.st_size) else { return .refused }
        let identity = SharedLockIdentity(device: info.st_dev, inode: info.st_ino)
        guard identity.matches(info, ownerUID: expectedOwnerUID, mode: 0o600),
              let bytes = Self.read(fd), bytes.count == info.st_size,
              let record = try? JSONDecoder().decode(StagedPromotionRecord.self, from: bytes),
              record.storeID == storeID, record.groupDigest.count == 32, Self.encode(record) == bytes,
              named(Self.name, in: folder, matches: identity, mode: 0o600), gateCurrent else { return .refused }
        return .record(record, bytes, identity)
    }

    private func named(_ name: String, in folder: Int32, matches identity: SharedLockIdentity, mode: mode_t) -> Bool {
        var info = stat()
        return fstatat(folder, name, &info, AT_SYMLINK_NOFOLLOW) == 0
            && identity.matches(info, ownerUID: expectedOwnerUID, mode: mode)
    }

    private static func encode(_ record: StagedPromotionRecord) -> Data? {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return try? encoder.encode(record)
    }

    private static func sync(_ fd: Int32) -> Bool {
        fcntl(fd, F_FULLFSYNC) == 0 || fsync(fd) == 0
    }

    private static func write(_ bytes: Data, to fd: Int32) -> Bool {
        bytes.withUnsafeBytes { buffer in
            guard let start = buffer.baseAddress else { return false }
            var written = 0
            while written < buffer.count {
                let count = Darwin.write(fd, start.advanced(by: written), buffer.count - written)
                if count < 0 && errno == EINTR { continue }
                guard count > 0 else { return false }
                written += count
            }
            return true
        }
    }

    private static func read(_ fd: Int32) -> Data? {
        var bytes = Data()
        var buffer = [UInt8](repeating: 0, count: maximumSize + 1)
        while bytes.count <= maximumSize {
            let count = Darwin.read(fd, &buffer, buffer.count - bytes.count)
            if count < 0 && errno == EINTR { continue }
            guard count >= 0 else { return nil }
            if count == 0 { return bytes }
            bytes.append(contentsOf: buffer.prefix(count))
        }
        return nil
    }
}
