import Darwin
import Foundation
import XCTest

final class SharedGateTests: XCTestCase {
    private static let childVariable = "UNBRAID_SHARED_GATE_TEST_DIRECTORY"

    func testTwoProcessesStageExactlyOnce() throws {
        try race(count: 2, selector: "testTwoProcessesStageExactlyOnce")
    }

    func testTenProcessesStageExactlyOnce() throws {
        for _ in 0..<3 {
            try race(count: 10, selector: "testTenProcessesStageExactlyOnce")
            if ProcessInfo.processInfo.environment[Self.childVariable] != nil { return }
        }
    }

    func testBusyReturnsNoEvidence() throws {
        let f = try Fixture()
        defer { f.remove() }
        // A corrupt record would be refused if read. While contended it yields only busy.
        try Data([0]).write(to: f.recordFile)
        XCTAssertEqual(chmod(f.recordFile.path, 0o600), 0)
        let fd = open(f.lockFile.path, O_RDONLY | O_CLOEXEC)
        guard fd >= 0 else { return XCTFail("Could not open lock fixture") }
        defer { close(fd) }
        XCTAssertEqual(flock(fd, LOCK_EX | LOCK_NB), 0)
        XCTAssertEqual(f.store.read(), .busy)
        XCTAssertEqual(f.store.stage(f.baseline, replacing: nil) { _ in
            XCTFail("A busy writer must never reach the draft or write")
        }, .busy)
        XCTAssertEqual(try Data(contentsOf: f.recordFile), Data([0]))
        XCTAssertEqual(try f.lockMode(), 0o400)
        XCTAssertEqual(flock(fd, LOCK_UN), 0)
        XCTAssertEqual(f.store.read(), .entered(.refused))
        XCTAssertEqual(try f.lockMode(), 0o400)
    }

    func testWritableLockIsRefusedWithoutUpgrade() throws {
        let f = try Fixture(mode: 0o600)
        defer { f.remove() }
        XCTAssertEqual(f.store.read(), .unavailable)
        XCTAssertEqual(try f.lockMode(), 0o600)
    }

    func testExpectedOwnerIsChecked() throws {
        let f = try Fixture()
        defer { f.remove() }
        try f.seed()
        let owner = geteuid()
        let matching = PromotionStagingStore(directory: f.directory, lockIdentity: f.identity,
                                            storeID: f.baseline.storeID, expectedOwnerUID: owner)
        XCTAssertEqual(matching.read(), .entered(.record(f.baseline)))
        let wrong = PromotionStagingStore(directory: f.directory, lockIdentity: f.identity,
                                         storeID: f.baseline.storeID, expectedOwnerUID: owner ^ 1)
        XCTAssertEqual(wrong.read(), .unavailable)
    }

    func testUntrustedLocksAreRefused() throws {
        let f = try Fixture()
        defer { f.remove() }
        try f.seed()
        XCTAssertEqual(chmod(f.lockFile.path, 0), 0)
        XCTAssertEqual(f.store.read(), .unavailable)
        XCTAssertEqual(chmod(f.lockFile.path, 0o640), 0)
        XCTAssertEqual(f.store.read(), .unavailable)
        XCTAssertEqual(chmod(f.lockFile.path, 0o400), 0)
        let wrong = SharedLockIdentity(device: f.identity.device, inode: f.identity.inode ^ 1)
        XCTAssertEqual(PromotionStagingStore(directory: f.directory, lockIdentity: wrong, storeID: f.baseline.storeID).read(), .unavailable)
        let moved = f.directory.appending(path: "moved")
        try FileManager.default.moveItem(at: f.lockFile, to: moved)
        XCTAssertEqual(f.store.read(), .unavailable)
        XCTAssertEqual(symlink(moved.path, f.lockFile.path), 0)
        XCTAssertEqual(f.store.read(), .unavailable)
        XCTAssertEqual(unlink(f.lockFile.path), 0)
        XCTAssertEqual(link(moved.path, f.lockFile.path), 0)
        XCTAssertEqual(f.store.read(), .unavailable)
        XCTAssertEqual(unlink(f.lockFile.path), 0)
        try Data().write(to: f.lockFile)
        XCTAssertEqual(chmod(f.lockFile.path, 0o400), 0)
        XCTAssertEqual(f.store.read(), .unavailable)
        XCTAssertEqual(f.store.stage(f.next, replacing: f.baseline), .unavailable)
    }

    func testReentryAndReplacedHeldLockAreRefused() throws {
        let f = try Fixture()
        defer { f.remove() }
        try f.seed()
        XCTAssertEqual(try Data(contentsOf: f.recordFile), try canonicalBytes(f.baseline))
        let moved = f.directory.appending(path: "moved")
        let outcome = f.store.stage(f.next, replacing: f.baseline) { point in
            guard point == .prepared else { return XCTFail("A lost lock must prevent installation") }
            XCTAssertEqual(f.store.read(), .unavailable)
            XCTAssertEqual(rename(f.lockFile.path, moved.path), 0)
            XCTAssertEqual(symlink(moved.path, f.lockFile.path), 0)
        }
        XCTAssertEqual(outcome, .lost)
        XCTAssertEqual(try Data(contentsOf: f.recordFile), try canonicalBytes(f.baseline))
    }

    func testProcessCutsPreserveRecordsAndSweepDrafts() throws {
        let selector = "testProcessCutsPreserveRecordsAndSweepDrafts"
        if let directory = childDirectory {
            let input = try input(at: directory, index: 0)
            let cut = try String(contentsOf: directory.appending(path: "cut"), encoding: .utf8)
            let outcome = input.store(at: directory).stage(input.next, replacing: input.baseline) { point in
                if point == .prepared && cut == "prepared" { _exit(71) }
                if point == .written && cut == "written" { _exit(72) }
            }
            if outcome == .entered(.staged(input.next)) && cut == "ack" { _exit(73) }
            XCTFail("Did not reach requested cut")
            return
        }
        for (cut, status) in [("prepared", 71), ("written", 72), ("ack", 73)] {
            let f = try Fixture()
            defer { f.remove() }
            try f.seed()
            try Data(cut.utf8).write(to: f.directory.appending(path: "cut"))
            let next = f.next
            try f.writeInput(index: 0, next: next)
            let child = try startChild(selector, in: f.directory, index: 0)
            defer { stopChild(child) }
            try waitUntil { !child.isRunning }
            XCTAssertEqual(child.terminationStatus, Int32(status), cut)
            let expected = cut == "prepared" ? f.baseline : next
            let unrelated = f.directory.appending(path: ".config.\(UUID().uuidString).tmp")
            try Data().write(to: unrelated)
            if cut == "prepared" {
                let drafts = try f.draftNames()
                XCTAssertEqual(drafts.count, 1)
                let draft = try XCTUnwrap(drafts.first)
                let sealedFolder = f.directory.appending(path: "sealed-sweep")
                try FileManager.default.createDirectory(at: sealedFolder, withIntermediateDirectories: false)
                let copy = sealedFolder.appending(path: draft)
                try FileManager.default.copyItem(at: f.directory.appending(path: draft), to: copy)
                XCTAssertTrue(Sealed.sweepTemps(sealedFolder, now: .distantFuture))
                XCTAssertTrue(FileManager.default.fileExists(atPath: copy.path), "Sealed must leave promotion drafts alone")
            }
            XCTAssertEqual(f.store.read(), .entered(.record(expected)), cut)
            XCTAssertEqual(try Data(contentsOf: f.recordFile), try canonicalBytes(expected), cut)
            XCTAssertEqual(try f.draftNames(), [], cut)
            XCTAssertTrue(FileManager.default.fileExists(atPath: unrelated.path))
            if cut != "prepared" {
                XCTAssertEqual(f.store.stage(f.next, replacing: f.baseline), .entered(.refused))
            }
        }
    }

    func testCASRequiresExactPredecessorAndPrivateRecord() throws {
        let f = try Fixture()
        defer { f.remove() }
        XCTAssertEqual(f.store.read(), .entered(.missing))
        XCTAssertEqual(f.store.stage(f.next, replacing: nil), .entered(.refused))
        try f.seed()
        XCTAssertEqual(f.store.stage(f.next, replacing: nil), .entered(.refused))
        let wrongSetup = StagedPromotionRecord(storeID: f.baseline.storeID, generation: 0, nonce: f.baseline.nonce,
            setupRevision: 42, accountIncarnation: f.baseline.accountIncarnation, groupDigest: f.baseline.groupDigest)
        XCTAssertEqual(f.store.stage(f.next, replacing: wrongSetup), .entered(.refused))
        let foreign = PromotionStagingStore(directory: f.directory, lockIdentity: f.identity, storeID: UUID())
        XCTAssertEqual(foreign.read(), .entered(.refused))
        XCTAssertEqual(chmod(f.recordFile.path, 0o644), 0)
        XCTAssertEqual(f.store.read(), .entered(.refused))
        XCTAssertEqual(f.store.stage(f.next, replacing: f.baseline), .entered(.refused))
        XCTAssertEqual(chmod(f.recordFile.path, 0o600), 0)
        let moved = f.directory.appending(path: "other-record")
        try FileManager.default.moveItem(at: f.recordFile, to: moved)
        XCTAssertEqual(symlink(moved.path, f.recordFile.path), 0)
        XCTAssertEqual(f.store.read(), .entered(.refused))
        XCTAssertEqual(f.store.stage(f.next, replacing: f.baseline), .entered(.refused))
        XCTAssertEqual(unlink(f.recordFile.path), 0)
        try FileManager.default.moveItem(at: moved, to: f.recordFile)
        let next = f.next
        XCTAssertEqual(f.store.stage(next, replacing: f.baseline), .entered(.staged(next)))
        XCTAssertEqual(f.store.read(), .entered(.record(next)))
        XCTAssertEqual(f.store.stage(f.next, replacing: f.baseline), .entered(.refused))
    }

    func testAcknowledgementRequiresExactReadBack() throws {
        let f = try Fixture()
        defer { f.remove() }
        try f.seed()
        let next = f.next
        let bytes = try canonicalBytes(next) + Data([10])
        let outcome = f.store.stage(next, replacing: f.baseline) { point in
            guard point == .written else { return }
            // Same decoded fields, different on-disk bytes.
            do {
                try bytes.write(to: f.recordFile)
            } catch {
                XCTFail("Could not change the read-back bytes")
            }
        }
        XCTAssertEqual(outcome, .entered(.uncertain))
        XCTAssertEqual(try Data(contentsOf: f.recordFile), bytes)
    }

    private struct Input: Codable {
        let device: dev_t
        let inode: ino_t
        let baseline: StagedPromotionRecord
        let next: StagedPromotionRecord

        func store(at directory: URL) -> PromotionStagingStore {
            PromotionStagingStore(directory: directory, lockIdentity: .init(device: device, inode: inode),
                                 storeID: baseline.storeID)
        }
    }

    private struct Fixture {
        let directory: URL
        let identity: SharedLockIdentity
        let baseline: StagedPromotionRecord

        init(mode: mode_t = 0o400) throws {
            directory = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
            let lock = directory.appending(path: SharedLockIdentity.name)
            do {
                try Data().write(to: lock)
                var info = stat()
                guard chmod(lock.path, mode) == 0, lstat(lock.path, &info) == 0 else {
                    throw POSIXError(.EIO)
                }
                identity = .init(device: info.st_dev, inode: info.st_ino)
            } catch {
                try? FileManager.default.removeItem(at: directory)
                throw error
            }
            baseline = StagedPromotionRecord(storeID: UUID(), generation: 0, nonce: UUID(), setupRevision: 3,
                accountIncarnation: UUID(), groupDigest: Data(repeating: 1, count: 32))
        }

        var lockFile: URL { directory.appending(path: SharedLockIdentity.name) }
        var recordFile: URL { directory.appending(path: PromotionStagingStore.name) }
        var store: PromotionStagingStore { .init(directory: directory, lockIdentity: identity, storeID: baseline.storeID) }
        var next: StagedPromotionRecord {
            StagedPromotionRecord(storeID: baseline.storeID, generation: 1, nonce: UUID(), setupRevision: 4,
                            accountIncarnation: baseline.accountIncarnation, groupDigest: Data(repeating: 2, count: 32))
        }

        func seed() throws {
            XCTAssertEqual(store.stage(baseline, replacing: nil), .entered(.staged(baseline)))
            XCTAssertEqual(try lockMode(), 0o400)
            var info = stat()
            guard lstat(recordFile.path, &info) == 0 else { throw POSIXError(.EIO) }
            XCTAssertEqual(info.st_mode & 0o7777, 0o600)
        }

        func lockMode() throws -> mode_t {
            var info = stat()
            guard lstat(lockFile.path, &info) == 0 else { throw POSIXError(.EIO) }
            return info.st_mode & 0o7777
        }

        func draftNames() throws -> [String] {
            try FileManager.default.contentsOfDirectory(atPath: directory.path)
                .filter { $0.hasPrefix(".\(PromotionStagingStore.name).") }
        }

        func writeInput(index: Int, next: StagedPromotionRecord) throws {
            let input = Input(device: identity.device, inode: identity.inode, baseline: baseline, next: next)
            try JSONEncoder().encode(input).write(to: directory.appending(path: "input-\(index)"))
        }

        func remove() { try? FileManager.default.removeItem(at: directory) }
    }

    private var childDirectory: URL? {
        ProcessInfo.processInfo.environment[Self.childVariable].map { URL(fileURLWithPath: $0, isDirectory: true) }
    }

    private func input(at directory: URL, index: Int) throws -> Input {
        try JSONDecoder().decode(Input.self, from: Data(contentsOf: directory.appending(path: "input-\(index)")))
    }

    private func canonicalBytes(_ record: StagedPromotionRecord) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return try encoder.encode(record)
    }

    private func race(count: Int, selector: String) throws {
        if let directory = childDirectory {
            let index = try XCTUnwrap(ProcessInfo.processInfo.environment["UNBRAID_SHARED_GATE_TEST_INDEX"].flatMap(Int.init))
            let input = try input(at: directory, index: index)
            let store = input.store(at: directory)
            let prepared = directory.appending(path: "prepared")
            let release = directory.appending(path: "release")
            let winner = directory.appending(path: "winner-0")
            if index == 0 {
                let outcome = store.stage(input.next, replacing: input.baseline) { point in
                    guard point == .prepared else { return }
                    do {
                        try Data().write(to: prepared)
                        try waitUntil { FileManager.default.fileExists(atPath: release.path) }
                    } catch {
                        XCTFail("Could not hold the prepared writer: \(error)")
                    }
                }
                guard outcome == .entered(.staged(input.next)) else {
                    return XCTFail("The held writer did not win: \(outcome)")
                }
                try Data().write(to: winner)
            } else {
                try waitUntil { FileManager.default.fileExists(atPath: prepared.path) }
                let outcome = store.stage(input.next, replacing: input.baseline)
                XCTAssertEqual(outcome, .busy)
                try Data().write(to: directory.appending(path: "attempted-\(index)"))
                try waitUntil { FileManager.default.fileExists(atPath: winner.path) }
                try waitUntil {
                    let retry = store.stage(input.next, replacing: input.baseline)
                    if retry == .busy { return false }
                    XCTAssertEqual(retry, .entered(.refused))
                    return true
                }
            }
            return
        }

        let f = try Fixture()
        defer { f.remove() }
        try f.seed()
        var children: [Process] = []
        defer { children.forEach(stopChild) }
        let candidates = (0..<count).map { _ in f.next }
        for (index, candidate) in candidates.enumerated() {
            try f.writeInput(index: index, next: candidate)
            children.append(try startChild(selector, in: f.directory, index: index))
        }
        try waitUntil {
            children.indices.dropFirst().allSatisfy {
                FileManager.default.fileExists(atPath: f.directory.appending(path: "attempted-\($0)").path)
            }
        }
        XCTAssertEqual(try f.draftNames().count, 1)
        try Data().write(to: f.directory.appending(path: "release"))
        try waitUntil { children.allSatisfy { !$0.isRunning } }
        for child in children { XCTAssertEqual(child.terminationStatus, 0) }
        let winners = children.indices.filter { FileManager.default.fileExists(atPath: f.directory.appending(path: "winner-\($0)").path) }
        XCTAssertEqual(winners.count, 1)
        let winner = try XCTUnwrap(winners.first)
        XCTAssertEqual(f.store.read(), .entered(.record(candidates[winner])))
    }

    private func startChild(_ selector: String, in directory: URL, index: Int) throws -> Process {
        let child = Process()
        child.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
        child.arguments = ["xctest", "-XCTest", "SharedGateTests/\(selector)", Bundle(for: Self.self).bundleURL.path]
        child.environment = [Self.childVariable: directory.path, "UNBRAID_SHARED_GATE_TEST_INDEX": String(index)]
        child.standardOutput = FileHandle.nullDevice
        child.standardError = FileHandle.nullDevice
        try child.run()
        return child
    }

    private func stopChild(_ child: Process) {
        if child.isRunning { child.terminate() }
        child.waitUntilExit()
    }

    private func waitUntil(_ condition: () throws -> Bool) throws {
        let deadline = ContinuousClock.now + .seconds(30)
        while try !condition() {
            guard ContinuousClock.now < deadline else { throw POSIXError(.ETIMEDOUT) }
            Thread.sleep(forTimeInterval: 0.01)
        }
    }
}
