import Darwin
import Foundation
import Synchronization
import XCTest

/// A private, catch-all URLProtocol for the injected transport. It never falls through to a socket.
@MainActor
final class RenewalHTTPFake {
    struct Step {
        let wire: Stub.Reply
        let before: (@MainActor () throws -> Void)?

        init(_ method: String, _ url: String, headers: [String: String] = [:], body: [String: String]? = nil,
             reply: String, lostReply: Bool = false, before: (@MainActor () throws -> Void)? = nil) {
            wire = Stub.Reply(method: method, url: url, headers: headers, body: body,
                              reply: Data(reply.utf8), lostReply: lostReply)
            self.before = before
        }
    }

    private var steps: ArraySlice<Step>
    private var postBodies: [Data] = []
    private let session: URLSession
    var remaining: Int { steps.count }
    var identicalPostBodies: Bool { postBodies.count == 2 && postBodies[0] == postBodies[1] }

    init(_ steps: [Step]) {
        self.steps = steps[...]
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [Stub.self]
        config.timeoutIntervalForResource = 5
        config.urlCache = nil
        session = URLSession(configuration: config)
    }

    deinit { session.invalidateAndCancel() }

    func send(_ outgoing: URLRequest) async throws -> (Int, Data) {
        guard let step = steps.popFirst() else {
            XCTFail("Unexpected request to offline renewal API")
            throw URLError(.unsupportedURL)
        }
        try step.before?()
        if let body = outgoing.httpBody { postBodies.append(body) }
        let id = UUID().uuidString
        var request = outgoing
        request.setValue(id, forHTTPHeaderField: Stub.fixtureHeader)
        Stub.replies.withLock { $0[id] = step.wire }
        defer {
            let reachedProtocol = Stub.replies.withLock { $0.removeValue(forKey: id) == nil }
            XCTAssertTrue(reachedProtocol, "The request did not reach the offline URL protocol")
        }
        let (bytes, response) = try await session.data(for: request)
        return (try XCTUnwrap(response as? HTTPURLResponse).statusCode, bytes)
    }

    func get(_ request: URLRequest) async throws -> Data {
        let (status, data) = try await send(request)
        try Http.check(status, credentials: false)
        return data
    }

    final nonisolated class Stub: URLProtocol, @unchecked Sendable {
        struct Reply: Sendable {
            let method: String
            let url: String
            let headers: [String: String]
            let body: [String: String]?
            let reply: Data
            let lostReply: Bool
        }

        static let fixtureHeader = "X-Renewal-Test-Request"
        static let replies = Mutex<[String: Reply]>([:])

        override class func canInit(with request: URLRequest) -> Bool { true }
        override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

        override func startLoading() {
            guard let id = request.value(forHTTPHeaderField: Self.fixtureHeader),
                  let expected = Self.replies.withLock({ $0.removeValue(forKey: id) }),
                  let url = request.url else {
                XCTFail("Unscripted request reached the offline URL protocol")
                client?.urlProtocol(self, didFailWithError: URLError(.unsupportedURL))
                return
            }
            let body = requestBody()
            let fields = body.flatMap { try? JSONDecoder().decode([String: String].self, from: $0) }
            let matches = request.httpMethod == expected.method && url.absoluteString == expected.url
                && expected.headers.allSatisfy { request.value(forHTTPHeaderField: $0.key) == $0.value }
                && (expected.body == nil ? body == nil : fields == expected.body)
            guard matches else {
                XCTFail("Offline API received a different method, URL, header or JSON body than expected")
                client?.urlProtocol(self, didFailWithError: URLError(.badURL))
                return
            }
            guard !expected.lostReply else {
                client?.urlProtocol(self, didFailWithError: URLError(.timedOut))
                return
            }
            let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: expected.reply)
            client?.urlProtocolDidFinishLoading(self)
        }

        override func stopLoading() {}

        private func requestBody() -> Data? {
            if let data = request.httpBody { return data }
            guard let stream = request.httpBodyStream else { return nil }
            stream.open()
            defer { stream.close() }
            var body = Data()
            var buffer = [UInt8](repeating: 0, count: 1024)
            while body.count < 8192 {
                let read = stream.read(&buffer, maxLength: buffer.count)
                if read < 0 { return nil }
                if read == 0 { return body }
                body.append(contentsOf: buffer.prefix(read))
            }
            return nil
        }
    }
}

nonisolated final class RenewalAccountWriteFault: Sendable {
    private enum State: Equatable { case idle, armed(String), interrupted }
    private let state = Mutex(State.idle)
    var didInterrupt: Bool { state.withLock { $0 == .interrupted } }
    func arm(file: String = "accounts.bin") { state.withLock { $0 = .armed(file) } }

    func interrupt(name: String, in directory: URL) {
        guard state.withLock({ $0 == .armed(name) }) else { return }
        // Remove the prepared temp file after fsync, just before its rename. The old file remains in place.
        guard let contents = try? FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil),
              let temp = contents.first(where: { $0.lastPathComponent.hasPrefix("." + name + ".") }),
              (try? FileManager.default.removeItem(at: temp)) != nil else { return }
        state.withLock { $0 = .interrupted }
    }
}

/// Models the idle, authenticated extension and its protected registers. The journal and sealed
/// slot use real disk writes, and withdrawal, activation, and unattended consumption use the real policy.
nonisolated final class RenewalTestTunnel: Sendable {
    typealias Ledger = RenewalLedger
    typealias Transitions = RenewalTransitions

    let staging = Staging()
    private let owner = Ledger.Owner(uid: geteuid(), incarnation: UUID())
    private let eligibility = Ledger.Version(epoch: UUID(), sequence: 0)
    private let setup: Mutex<String>
    /// A reference, so the ledger's read closure can share it (a Mutex can't be captured by copy).
    private final class AnchorCell: Sendable { let value = Mutex<Ledger.ProtectedAnchor?>(nil) }
    private let anchorCell = AnchorCell()
    private let pin: Mutex<RenewalSealSlot.Protected?>
    private let withdrawn = Mutex<Transitions.StageWithdrawal?>(nil)
    private let interruptConfirmation = Mutex(false)
    private let ledger: Ledger

    init(vault: Sealed, setup: String) throws {
        self.setup = Mutex(setup)
        let path = vault.dir.appending(path: RenewalLockIdentity.name).path
        let fd = Darwin.open(path, O_RDONLY | O_CLOEXEC | O_CREAT | O_EXCL | O_NOFOLLOW, RenewalLockIdentity.currentMode)
        guard fd >= 0 else { throw Fail("Test renewal lock could not be created") }
        defer { Darwin.close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0 else { throw Fail("Test renewal lock could not be identified") }
        ledger = Ledger(vault: vault, lockIdentity: .init(device: info.st_dev, inode: info.st_ino),
                        readAnchor: { [anchorCell] _ in anchorCell.value.withLock { $0.map(Ledger.AnchorRead.present) ?? .missing } })
        let version = Ledger.Version(epoch: UUID(), sequence: 0)
        let bytes = try RenewalSealSlot.Envelope(format: 1, version: version, stamp: nil, bytes: nil).encoded()
        pin = Mutex(.stable(.init(version, bytes: bytes)))
        guard vault.write(RenewalSealSlot.name, bytes) else { throw Fail("Could not initialize test seal slot") }

        let journal = Ledger.Journal(format: 1, owner: owner,
            operation: .init(generation: 0, revision: 0, nonce: UUID()),
            phase: .enrolled, priorAnchor: nil, priorSeal: nil, activeSeal: nil)
        let enrollment = try Ledger.encode(journal)
        guard ledger.replaceJournal(journal, for: owner, bytes: enrollment) else { throw Fail("Could not enroll test owner") }
        anchorCell.value.withLock { $0 = .stable(.binding(journal, bytes: enrollment)) }
    }

    private func evidence() -> Transitions.Evidence {
        // The bound slot supplies the seal and slot version from disk when checking transitions.
        .init(authenticatedOwner: owner, engine: .idle, onDemandSuspended: true, globalSeal: .unavailable,
              setup: setup.withLock { $0 }, sealSlotVersion: nil, eligibilityVersion: eligibility)
    }

    private var slot: RenewalSealSlot {
        .init(ledger: ledger, readPin: { self.pin.withLock { $0 } }, compareAndAdvance: { old, new, eligible in
            self.pin.withLock {
                guard $0 == old, eligible(self.evidence()) else { return false }
                if case .stable = new, self.interruptConfirmation.withLock({ $0 }) { return false }
                $0 = new
                return true
            }
        })
    }

    private var transitions: Transitions {
        .init(slot: slot, evidence: { self.evidence() }, commitAnchor: { old, new, eligible in
            self.anchorCell.value.withLock {
                guard $0 == old, eligible(self.evidence()) else { return false }
                $0 = new
                return true
            }
        }, invalidateStages: { withdrawal in
            self.staging.clear(uid: withdrawal.owner.uid)
            self.withdrawn.withLock { $0 = withdrawal }
            return true
        }, stagesInvalidated: { withdrawal in self.withdrawn.withLock { $0 == withdrawal } })
    }

    func noteSetup(_ stamp: String) { setup.withLock { $0 = stamp } }

    func sealedConfig(privateKey: String) throws -> Data {
        let config = JSON.encode(["private_key": privateKey])
        return try XCTUnwrap(SealedPolicy.encode(config, owner: owner.uid, setup: setup.withLock { $0 }))
    }

    func stage(_ bytes: Data) throws -> String {
        let config = try XCTUnwrap(SealedPolicy.decode(bytes)?.config)
        return try staging.stage(config, persist: true, uid: owner.uid, epoch: staging.epoch(for: owner.uid)).token
    }

    func withdraw(generation: UInt64) throws -> Transitions.Request {
        let current = try XCTUnwrap(slot.read())
        guard case .verified(let prior, _) = ledger.read(owner) else { throw Fail("Missing test owner journal") }
        let operation = Ledger.Operation(generation: generation, revision: 2 * generation - 1, nonce: UUID())
        let request = Transitions.Request(owner: owner, expected: prior, operation: operation, priorSeal: current.stamp)
        let proof = Ledger.WithdrawalProof(sealSlot: current.version, eligibility: eligibility)
        let result = transitions.withdraw(.init(operation: request, setup: setup.withLock { $0 }, proof: proof))
        guard result == .committed(.init(owner: owner, operation: operation, phase: .withdrawn)),
              case .verified(let after, _) = ledger.read(owner) else { throw Fail("Could not withdraw test tunnel") }
        return .init(owner: owner, expected: after,
                     operation: .init(generation: generation, revision: 2 * generation, nonce: UUID()), priorSeal: current.stamp)
    }

    func isWithdrawn(_ request: Transitions.Request) -> Bool {
        guard case .verified(let current, let journal) = ledger.read(owner) else { return false }
        return current == request.expected && journal.phase == .withdrawn
    }

    func activate(_ request: Transitions.Request, bytes: Data) throws {
        let result = transitions.activate(request, setup: setup.withLock { $0 }, replacement: bytes)
        guard result == .committed(.init(owner: owner, operation: request.operation, phase: .active)) else {
            throw Fail("Could not activate test tunnel")
        }
    }

    func attempt() throws -> Ledger.SealedAttempt {
        let current = try XCTUnwrap(slot.read())
        return .init(nonce: UUID(), eligibility: eligibility, slot: current.version, seal: try XCTUnwrap(current.stamp))
    }

    func consume(_ attempt: Ledger.SealedAttempt, bytes: Data) -> Ledger.Consumption {
        slot.consumeSealedAttempt(attempt, bytes: bytes) { $0 == attempt }
    }

    func confirmInterruptedActivation(_ request: Transitions.Request, bytes: Data,
                                      outgoing: Ledger.SealedAttempt, old: Data) throws {
        let stamp = setup.withLock { $0 }
        interruptConfirmation.withLock { $0 = true }
        XCTAssertEqual(transitions.activate(request, setup: stamp, replacement: bytes), .uncertain)
        XCTAssertTrue(slot.read() == nil, "A pending slot is not available for unattended start")
        XCTAssertEqual(consume(outgoing, bytes: old), .refused)
        interruptConfirmation.withLock { $0 = false }
        XCTAssertEqual(transitions.reconcileInstalledSlot(request, setup: stamp, replacement: old), .refused)
        XCTAssertEqual(transitions.reconcileInstalledSlot(request, setup: stamp, replacement: bytes), .confirmed)
        let replacement = try attempt()
        XCTAssertEqual(consume(replacement, bytes: bytes), .refused, "Slot confirmation alone cannot publish the journal")
        XCTAssertEqual(transitions.activate(request, setup: stamp, replacement: bytes),
                       .reconciled(.init(owner: owner, operation: request.operation, phase: .active)))
        XCTAssertEqual(consume(replacement, bytes: bytes), .consumed)
        XCTAssertEqual(consume(outgoing, bytes: old), .refused)
    }
}
