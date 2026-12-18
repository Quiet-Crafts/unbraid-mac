import Darwin
import Foundation
import XCTest

final class PublicationLockTests: XCTestCase {
    private static let childDirectory = "UNBRAID_PUBLICATION_TEST_DIRECTORY"
    private static let childIntent = "UNBRAID_PUBLICATION_TEST_INTENT"
    private static let childDevice = "UNBRAID_PUBLICATION_TEST_DEVICE"
    private static let childInode = "UNBRAID_PUBLICATION_TEST_INODE"
    private static let childExpectsBusy = "UNBRAID_PUBLICATION_TEST_EXPECTS_BUSY"
    private static let digest = Data(repeating: 0x41, count: 32)

    func testChildContendsAndThenPublishesThroughReadOnlyHandoff() throws {
        let environment = ProcessInfo.processInfo.environment
        if let path = environment[Self.childDirectory] {
            let directory = URL(fileURLWithPath: path, isDirectory: true)
            let device = try XCTUnwrap(environment[Self.childDevice].flatMap(dev_t.init))
            let inode = try XCTUnwrap(environment[Self.childInode].flatMap(ino_t.init))
            let f = Fixture(directory: directory, identity: .init(device: device, inode: inode))
            let intent = try XCTUnwrap(environment[Self.childIntent].flatMap(UUID.init(uuidString:)))
            let permit = PublicationLock.Permit(intent: intent, operationDigest: Self.digest)
            let descriptor = FileHandle.standardInput
            XCTAssertEqual(fcntl(descriptor.fileDescriptor, F_GETFL) & O_ACCMODE, O_RDONLY)
            let expectsBusy = environment[Self.childExpectsBusy] == "1"
            if expectsBusy {
                XCTAssertEqual(f.lock.invalidate(before: { _ in
                    XCTFail("A contending writer reached its saved edit")
                    return false
                }), .busy)
            }
            let result = f.lock.publish(permit, using: descriptor, checking: { true }, rename: f.rename)
            XCTAssertEqual(result, expectsBusy ? .busy : .entered(true))
            return
        }

        try withPrepared { f, permit, descriptor in
            let result = f.lock.publish(permit, using: descriptor, checking: {
                do {
                    try self.runChild(f, permit, descriptor, expectsBusy: true)
                } catch {
                    XCTFail("Could not run contending child: \(error)")
                }
                return false
            }, rename: unexpectedRename)
            XCTAssertEqual(result, .entered(false))
            try f.assertBaseline()
            try runChild(f, permit, descriptor, expectsBusy: false)
            XCTAssertEqual(try Data(contentsOf: f.config), Data("replacement".utf8))
        }
    }

    func testReplacedLockInodeRefusesRename() throws {
        try withPrepared { f, permit, descriptor in
            try f.replaceLock()
            XCTAssertNil(f.lock.openHandoff())
            XCTAssertEqual(f.lock.publish(permit, using: descriptor, checking: { true }, rename: unexpectedRename),
                           .unavailable)
            try f.assertBaseline()
        }
    }

    func testReplacedInodeDuringFinalCheckRefusesRename() throws {
        try withPrepared { f, permit, descriptor in
            let result = f.lock.publish(permit, using: descriptor, checking: {
                do {
                    try f.replaceLock()
                } catch {
                    XCTFail("Could not replace the fixture lock: \(error)")
                }
                return true
            }, rename: unexpectedRename)
            XCTAssertEqual(result, .lost)
            try f.assertBaseline()
        }
    }

    func testEditDuringFinalCheckRefusesRename() throws {
        try withPrepared { f, permit, descriptor in
            let result = f.lock.publish(permit, using: descriptor, checking: {
                do {
                    // Flip a byte without changing the length or inode. The checksum now disagrees.
                    var edited = try Data(contentsOf: f.lockFile)
                    edited[edited.count - 1] ^= 1
                    try edited.write(to: f.lockFile)
                } catch {
                    XCTFail("Could not tear the fixture record: \(error)")
                }
                return true
            }, rename: unexpectedRename)
            XCTAssertEqual(result, .entered(false))
            XCTAssertEqual(f.lock.prepare(permit), .entered(false))
            try f.assertBaseline()
        }
    }

    func testWritableAndForeignHandoffsRefuseRename() throws {
        try withPrepared { f, permit, _ in
            let writable = try FileHandle(forUpdating: f.lockFile)
            let foreign = try FileHandle(forReadingFrom: f.config)
            defer {
                try? writable.close()
                try? foreign.close()
            }
            for descriptor in [writable, foreign] {
                XCTAssertEqual(f.lock.publish(permit, using: descriptor, checking: { true }, rename: unexpectedRename),
                               .entered(false))
            }
            try f.assertBaseline()
        }
    }

    func testPreparedDigestMustMatch() throws {
        try withPrepared { f, permit, descriptor in
            let changed = PublicationLock.Permit(intent: permit.intent, operationDigest: Data(repeating: 0x42, count: 32))
            XCTAssertEqual(f.lock.publish(changed, using: descriptor, checking: { true }, rename: unexpectedRename),
                           .entered(false))
            try f.assertBaseline()
        }
    }

    func testDelayedPrepareCannotUseInvalidatedIntent() throws {
        try withPrepared { f, permit, descriptor in
            XCTAssertEqual(f.lock.prepare(permit), .entered(false))
            let newIntent = try f.newIntent()
            XCTAssertNotEqual(newIntent, permit.intent)
            XCTAssertEqual(f.lock.prepare(permit), .entered(false))
            let next = PublicationLock.Permit(intent: newIntent, operationDigest: Self.digest)
            XCTAssertEqual(f.lock.prepare(next), .entered(true))
            XCTAssertEqual(f.lock.publish(next, using: descriptor, checking: { true }, rename: f.rename), .entered(true))
        }
    }

    func testRenewalDefeatsDelayedPublish() throws { try assertWriterInvalidates(.renewal, leaves: "renewed") }
    func testClearDefeatsDelayedPublish() throws { try assertWriterInvalidates(.clear, leaves: "cleared") }
    func testResetDefeatsDelayedPublish() throws { try assertWriterInvalidates(.reset, leaves: "defaults") }
    func testEraseDefeatsDelayedPublish() throws { try assertWriterInvalidates(.erase, leaves: nil) }

    func testInvalidationUpdatesRecordBeforeAdmittingWriter() throws {
        try withPrepared { f, _, _ in
            let before = try Data(contentsOf: f.lockFile)
            let outcome = f.lock.invalidate { _ in try? Data(contentsOf: f.lockFile) }
            guard case .entered(let after?) = outcome else {
                return XCTFail("Could not read the record inside the admitted writer")
            }
            XCTAssertNotEqual(after, before)
            XCTAssertEqual(try Data(contentsOf: f.lockFile), after)
        }
    }

    func testRefusedInvalidationDoesNotAdmitWriter() throws {
        try withPrepared { f, _, _ in
            try FileManager.default.removeItem(at: f.lockFile)
            var store = FakeStore()
            XCTAssertEqual(store.erase(using: f.lock), .unavailable)
            XCTAssertEqual(store.saved, "existing")
            try f.assertBaseline()
        }
    }

    private struct FakeStore {
        var saved: String? = "existing"

        mutating func renew(using lock: PublicationLock) -> SharedGateOutcome<Bool> { save("renewed", using: lock) }
        mutating func clear(using lock: PublicationLock) -> SharedGateOutcome<Bool> { save("cleared", using: lock) }
        mutating func reset(using lock: PublicationLock) -> SharedGateOutcome<Bool> { save("defaults", using: lock) }
        mutating func erase(using lock: PublicationLock) -> SharedGateOutcome<Bool> { save(nil, using: lock) }

        private mutating func save(_ value: String?, using lock: PublicationLock) -> SharedGateOutcome<Bool> {
            lock.invalidate(before: { _ in
                saved = value
                return true
            })
        }
    }

    private enum Writer { case renewal, clear, reset, erase }

    private func assertWriterInvalidates(_ writer: Writer, leaves expected: String?) throws {
        try withPrepared { f, permit, descriptor in
            var store = FakeStore()
            let outcome: SharedGateOutcome<Bool>
            switch writer {
            case .renewal: outcome = store.renew(using: f.lock)
            case .clear: outcome = store.clear(using: f.lock)
            case .reset: outcome = store.reset(using: f.lock)
            case .erase: outcome = store.erase(using: f.lock)
            }
            XCTAssertEqual(outcome, .entered(true))
            XCTAssertEqual(store.saved, expected)
            XCTAssertEqual(f.lock.publish(permit, using: descriptor, checking: { true }, rename: unexpectedRename),
                           .entered(false))
            try f.assertBaseline()
        }
    }

    private func unexpectedRename() -> Bool {
        XCTFail("A refused publication reached rename")
        return false
    }

    private func withPrepared(_ body: (Fixture, PublicationLock.Permit, FileHandle) throws -> Void) throws {
        let directory = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let lockFile = directory.appending(path: PublicationLock.name)
        try Data().write(to: lockFile)
        guard chmod(lockFile.path, 0o600) == 0 else { throw POSIXError(.EIO) }
        let f = try Fixture(existing: directory)
        try Data("baseline".utf8).write(to: f.config)
        try Data("replacement".utf8).write(to: f.draft)
        let permit = PublicationLock.Permit(intent: try f.newIntent(), operationDigest: Self.digest)
        XCTAssertEqual(f.lock.prepare(permit), .entered(true))
        let descriptor = try XCTUnwrap(f.lock.openHandoff())
        defer { try? descriptor.close() }
        try body(f, permit, descriptor)
    }

    private struct Fixture {
        let directory: URL
        let identity: SharedLockIdentity
        let lock: PublicationLock

        init(directory: URL, identity: SharedLockIdentity) {
            self.directory = directory
            self.identity = identity
            lock = PublicationLock(directory: directory, identity: identity)
        }

        init(existing directory: URL) throws {
            var info = stat()
            guard lstat(directory.appending(path: PublicationLock.name).path, &info) == 0 else {
                throw POSIXError(.EIO)
            }
            self.init(directory: directory, identity: .init(device: info.st_dev, inode: info.st_ino))
        }

        var lockFile: URL { directory.appending(path: PublicationLock.name) }
        var config: URL { directory.appending(path: "config") }
        var draft: URL { directory.appending(path: "draft") }

        func newIntent() throws -> UUID {
            guard case .entered(let intent) = lock.invalidate(before: { $0 }) else {
                throw POSIXError(.EIO)
            }
            return intent
        }

        func rename() -> Bool { Darwin.rename(draft.path, config.path) == 0 }

        func assertBaseline() throws {
            XCTAssertEqual(try Data(contentsOf: config), Data("baseline".utf8))
            XCTAssertTrue(FileManager.default.fileExists(atPath: draft.path))
        }

        func replaceLock() throws {
            let moved = directory.appending(path: "old-publication-lock")
            try FileManager.default.moveItem(at: lockFile, to: moved)
            try Data(contentsOf: moved).write(to: lockFile)
            guard chmod(lockFile.path, 0o600) == 0 else { throw POSIXError(.EIO) }
        }
    }

    private func runChild(_ f: Fixture, _ permit: PublicationLock.Permit, _ descriptor: FileHandle,
                          expectsBusy: Bool) throws {
        let child = Process()
        child.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
        child.arguments = ["xctest", "-XCTest", "PublicationLockTests/testChildContendsAndThenPublishesThroughReadOnlyHandoff", Bundle(for: Self.self).bundleURL.path]
        child.environment = [
            Self.childDirectory: f.directory.path,
            Self.childIntent: permit.intent.uuidString,
            Self.childDevice: String(f.identity.device),
            Self.childInode: String(f.identity.inode),
            Self.childExpectsBusy: expectsBusy ? "1" : "0"
        ]
        child.standardInput = descriptor
        child.standardOutput = FileHandle.nullDevice
        child.standardError = FileHandle.nullDevice
        try child.run()
        let deadline = ContinuousClock.now + .seconds(30)
        while child.isRunning {
            guard ContinuousClock.now < deadline else {
                child.terminate()
                throw POSIXError(.ETIMEDOUT)
            }
            Thread.sleep(forTimeInterval: 0.01)
        }
        XCTAssertEqual(child.terminationStatus, 0)
    }
}
