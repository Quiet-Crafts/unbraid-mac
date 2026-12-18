import CryptoKit
import Darwin
import Foundation

/// A separate, pre-provisioned 0600 file per store. The owner pins its identity out of band.
/// Keep its inode until the session is revoked. This type never creates, renames or unlinks it.
nonisolated struct PublicationLock: Sendable {
    static let name = "publication.lock"
    private static let mode: mode_t = 0o600
    private static let digestSize = 32
    private static let nonceSize = 16
    private static let recordSize = 1 + nonceSize + digestSize + digestSize

    struct Permit: Equatable, Sendable {
        let intent: UUID
        let operationDigest: Data
    }

    private let file: URL
    private let identity: SharedLockIdentity
    private let ownerUID: uid_t

    init(directory: URL, identity: SharedLockIdentity, ownerUID: uid_t = geteuid()) {
        file = directory.appending(path: Self.name)
        self.identity = identity
        self.ownerUID = ownerUID
    }

    /// Send this separately opened handle over authenticated XPC. The receiver keeps it open through
    /// publication. The handle proves identity and grants read access. Lock ownership stays local.
    func openHandoff() -> FileHandle? {
        let fd = Darwin.open(file.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        guard fd >= 0 else { return nil }
        guard matches(fd) else {
            Darwin.close(fd)
            return nil
        }
        return FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    }

    /// A Store writer must enter here before mutating saved state. To start a new intent without a
    /// saved edit, return the nonce from the callback. A retry after contention starts from scratch.
    /// The callback is synchronous and must not enter another shared gate or perform XPC.
    func invalidate<T: Sendable>(before write: (UUID) -> T) -> SharedGateOutcome<T> {
        let result: SharedGateOutcome<T?> = run(writable: true) { fd in
            let intent = UUID()
            guard install(Self.record(intent: intent, digest: nil), in: fd) else { return nil }
            return write(intent)
        }
        switch result {
        case .entered(let value?): return .entered(value)
        case .entered(nil), .unavailable: return .unavailable
        case .busy: return .busy
        case .lost: return .lost
        }
    }

    /// Bind an already prepared digest to the same unoccupied intent.
    func prepare(_ permit: Permit) -> SharedGateOutcome<Bool> {
        run(writable: true) { fd in
            guard permit.operationDigest.count == Self.digestSize,
                  Self.readRecord(fd) == Self.record(intent: permit.intent, digest: nil) else { return false }
            return install(Self.record(intent: permit.intent, digest: permit.operationDigest), in: fd)
        }
    }

    /// The caller checks the exact predecessor and publication eligibility in `checking`. Pass only
    /// the prepared rename to `rename`, with no intervening work. Success means the rename happened.
    /// A caller must confirm the new envelope and directory durability separately before acknowledging it.
    func publish(_ permit: Permit, using descriptor: FileHandle, checking: () -> Bool, rename: () -> Bool)
        -> SharedGateOutcome<Bool> {
        run(writable: false) { _ in
            guard permit.operationDigest.count == Self.digestSize else { return false }
            let expected = Self.record(intent: permit.intent, digest: permit.operationDigest)
            func current() -> Bool {
                let fd = descriptor.fileDescriptor
                let flags = fcntl(fd, F_GETFL)
                return gateCurrent && flags >= 0 && flags & O_ACCMODE == O_RDONLY && matches(fd)
                    && Self.readRecord(fd) == expected && matches(fd) && gateCurrent
            }
            return current() && checking() && current() && rename()
        }
    }

    private func run<T: Sendable>(writable: Bool, _ body: (Int32) -> T) -> SharedGateOutcome<T> {
        SharedGate.run(file: file, identity: identity, ownerUID: ownerUID, mode: Self.mode, writable: writable, body)
    }

    private var gateCurrent: Bool {
        SharedGate.current(file: file, identity: identity, ownerUID: ownerUID, mode: Self.mode)
    }

    private func matches(_ fd: Int32) -> Bool {
        SharedGate.matches(file: file, descriptor: fd, identity: identity, ownerUID: ownerUID, mode: Self.mode)
    }

    private func install(_ bytes: Data, in fd: Int32) -> Bool {
        guard gateCurrent else { return false }
        #if UNBRAID_TESTS
        PublicationTestBoundary.hit(.beforeWrite)
        #endif
        let written = bytes.withUnsafeBytes { pwrite(fd, $0.baseAddress, $0.count, 0) }
        guard written == bytes.count else { return false }
        #if UNBRAID_TESTS
        PublicationTestBoundary.hit(.afterWrite)
        PublicationTestBoundary.hit(.beforeTruncate)
        #endif
        guard ftruncate(fd, off_t(bytes.count)) == 0 else { return false }
        #if UNBRAID_TESTS
        PublicationTestBoundary.hit(.afterTruncate)
        PublicationTestBoundary.hit(.beforeFileSync)
        #endif
        guard fcntl(fd, F_FULLFSYNC) == 0 || fsync(fd) == 0 else { return false }
        #if UNBRAID_TESTS
        PublicationTestBoundary.hit(.afterFileSync)
        #endif
        return Self.readRecord(fd) == bytes && gateCurrent
    }

    // Both states use the same length. An exact comparison includes the checksum, so a torn
    // record cannot match either the unoccupied intent or the prepared operation.
    private static func record(intent: UUID, digest: Data?) -> Data {
        var bytes = Data([digest == nil ? 0 : 1])
        withUnsafeBytes(of: intent.uuid) { bytes.append(contentsOf: $0) }
        bytes.append(digest ?? Data(repeating: 0, count: digestSize))
        bytes.append(contentsOf: SHA256.hash(data: bytes))
        return bytes
    }

    private static func readRecord(_ fd: Int32) -> Data? {
        var bytes = Data(count: recordSize + 1)
        let read = bytes.withUnsafeMutableBytes { pread(fd, $0.baseAddress, $0.count, 0) }
        return read == recordSize ? bytes.prefix(recordSize) : nil
    }
}
