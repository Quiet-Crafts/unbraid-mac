import CryptoKit
import Synchronization
import XCTest

/// A claim must be released when renewal ends or the account goes away.
@MainActor
final class RenewalReleaseTests: XCTestCase {
    private var dir: URL!
    private var defaults: UserDefaults!
    private var suite = ""

    override func setUp() async throws {
        dir = FileManager.default.temporaryDirectory.appending(path: "RenewalReleaseTests-\(UUID().uuidString)")
        suite = "RenewalReleaseTests-\(UUID().uuidString)"
        defaults = UserDefaults(suiteName: suite)
    }

    override func tearDown() async throws {
        await FileWork.shared.drain()
        try? FileManager.default.removeItem(at: dir)
        defaults.removePersistentDomain(forName: suite)
    }

    private func store(keyAccess: @escaping @Sendable (SymmetricKey) -> SymmetricKey? = { $0 }) -> Store {
        let key = SymmetricKey(size: .bits256)
        return Store(dir: dir, vault: Sealed(dir: dir, key: { keyAccess(key) }), defaults: defaults)
    }

    private func signIn(_ s: Store, _ blob: String = "initial") async throws -> KeyRenewal.Owner {
        await saveAccount(s, blob)
        return try XCTUnwrap(s.renewalOwner(.ivpn))
    }

    private func saveAccount(_ s: Store, _ blob: String?,
                             file: StaticString = #filePath, line: UInt = #line) async {
        let saved = await withCheckedContinuation { done in
            s.account("ivpn", blob) { done.resume(returning: $0) }
        }
        XCTAssertTrue(saved, "The account change did not reach disk", file: file, line: line)
    }

    /// No reservation was left behind: a claim can be taken now, and another one right after it is released.
    private func assertNoReservation(_ s: Store, _ owner: KeyRenewal.Owner,
                                    file: StaticString = #filePath, line: UInt = #line) throws {
        let first = try XCTUnwrap(s.reserveRenewal(owner, expecting: nil, engine: [1]),
                                  "a reservation outlived its exit", file: file, line: line)
        s.releaseRenewal(first)
        let second = try XCTUnwrap(s.reserveRenewal(owner, expecting: nil, engine: [1]),
                                   "releasing a claim left the provider claimed", file: file, line: line)
        s.releaseRenewal(second)
    }

    func testCancelledRenewalLeavesNoReservation() async throws {
        let task = Mutex<Task<KeyRenewal.State, Never>?>(nil)
        let s = store { key in
            task.withLock { $0?.cancel() }
            return key
        }
        let owner = try await signIn(s)
        let begin = Task { @MainActor in await s.renewal(owner, .begin(Data([1])), engineEpoch: { [1] }) }
        task.withLock { $0 = begin }
        let result = await begin.value
        task.withLock { $0 = nil }
        XCTAssertTrue(begin.isCancelled)
        XCTAssertEqual(result, .unavailable)
        try assertNoReservation(s, owner)
        // The interrupted claim is free for the recovery read that follows a cancellation.
        let claim = try XCTUnwrap(s.reserveRenewal(owner, expecting: nil, engine: [1]))
        defer { s.releaseRenewal(claim) }
        let fact = await s.reconcileRenewal(claim) { [1] }
        switch fact {
        case .inherited, .preparedHere: break
        default: return XCTFail("The interrupted renewal left no evidence to recover from: \(fact)")
        }
    }

    func testThrowingAccountReadLeavesNoReservation() async throws {
        let readingAccount = expectation(description: "The renewal is opening the saved account")
        let allowFailure = DispatchSemaphore(value: 0)
        let refuseNextKeyRead = Mutex(false)
        let s = store { key in
            let refuse = refuseNextKeyRead.withLock { refuse in
                let armed = refuse
                refuse = false
                return armed
            }
            guard refuse else { return key }
            readingAccount.fulfill()
            allowFailure.wait()
            return nil // Sealed.open throws after reading the existing accounts.bin.
        }
        let owner = try await signIn(s)
        XCTAssertTrue(exists("accounts.bin"))
        refuseNextKeyRead.withLock { $0 = true }
        let renewal = Task { @MainActor in await s.renewal(owner, .begin(Data([1])), engineEpoch: { [1] }) }
        await fulfillment(of: [readingAccount], timeout: 5)
        XCTAssertNil(s.reserveRenewal(owner, expecting: nil, engine: [1]), "The renewal was not in flight")
        allowFailure.signal()
        let result = await renewal.value
        XCTAssertEqual(result, .unavailable)
        XCTAssertFalse(exists("renew-ivpn.bin"))
        try assertNoReservation(s, owner)
    }

    func testRefusedSealedWriteLeavesNoReservation() async throws {
        let keyRequests = Mutex<Int?>(nil)
        let s = store { key in
            keyRequests.withLock { requests in
                guard let count = requests else { return key }
                requests = count + 1
                // Open the account with the correct key, then refuse the renewal write.
                return count == 0 ? key : nil
            }
        }
        let owner = try await signIn(s)
        XCTAssertFalse(exists("renew-ivpn.bin"))
        keyRequests.withLock { $0 = 0 }
        let result = await s.renewal(owner, .begin(Data([1])), engineEpoch: { [1] })
        XCTAssertEqual(result, .unavailable)
        let requests = keyRequests.withLock { requests in
            let count = requests
            requests = nil
            return count
        }
        XCTAssertEqual(requests, 2, "Expected a key request for the account read and another for the renewal write")
        XCTAssertFalse(exists("renew-ivpn.bin"))
        try assertNoReservation(s, owner)
        // The evidence is untouched, so the same intent can be started again.
        let claim = try XCTUnwrap(s.reserveRenewal(owner, expecting: nil, engine: [1]))
        defer { s.releaseRenewal(claim) }
        let evidence = await s.reconcileRenewal(claim) { [1] }
        XCTAssertEqual(evidence, .absent)
    }

    func testSignOutLeavesNoReservation() async throws {
        let s = store()
        let owner = try await signIn(s)
        _ = try XCTUnwrap(s.reserveRenewal(owner, expecting: nil, engine: [1]))
        await saveAccount(s, nil)
        XCTAssertNil(s.renewalOwner(.ivpn))
        XCTAssertFalse(s.hasRenewalReservationForTesting(.ivpn), "Sign-out left the provider claimed")
    }

    func testEraseLeavesNoReservation() async throws {
        let s = store()
        let owner = try await signIn(s)
        let evidence = await s.renewal(owner, .begin(Data([1])), engineEpoch: { [1] })
        guard case .pending = evidence else { return XCTFail("No renewal evidence to erase: \(evidence)") }
        XCTAssertTrue(exists("renew-ivpn.bin"))
        _ = try XCTUnwrap(s.reserveRenewal(owner, expecting: nil, engine: [1]))
        let erased = await s.forgetAll()
        XCTAssertTrue(erased)
        XCTAssertFalse(exists("renew-ivpn.bin"))
        XCTAssertNil(s.renewalOwner(.ivpn))
        XCTAssertFalse(s.hasRenewalReservationForTesting(.ivpn), "Erase left the provider claimed")
    }

    func testReplacedAccountLeavesNoReservation() async throws {
        let s = store()
        let owner = try await signIn(s)
        XCTAssertNotNil(s.reserveRenewal(owner, expecting: nil, engine: [1]))
        let replaced = try await signIn(s, "replacement-account")
        XCTAssertNotEqual(replaced, owner)
        try assertNoReservation(s, replaced)
    }

    private func exists(_ name: String) -> Bool {
        FileManager.default.fileExists(atPath: dir.appending(path: name).path)
    }
}
