import XCTest

/// The engine's side of a send, played by the test: what it was handed, and ways to be slow, silent or broken.
private final class FakeWire: Taildrop.SendWire, Taildrop.SendSession, @unchecked Sendable {
    private let lock = NSCondition()
    private(set) var written = Data()
    private(set) var finishedFiles = 0
    private(set) var closed = false
    private(set) var opened: [(name: String, size: Int64)] = []
    private var events: (@Sendable (Taildrop.SendEvent) -> Void)?

    /// Set before the send starts. Each runs on the send's own thread.
    var onOpen: () throws -> Void = {}
    var onWrite: (Int) throws -> Void = { _ in }
    /// Answers as a healthy device does: each file confirmed, then success after the last.
    var answers = true
    /// A write that never returns until the session is closed.
    var stalls = false

    func open(peer: String, files: [(name: String, size: Int64)],
              events: @escaping @Sendable (Taildrop.SendEvent) -> Void) throws -> any Taildrop.SendSession {
        try onOpen()
        locked { (opened, self.events) = (files, events) }
        return self
    }

    func disconnect() {}

    func write(_ data: Data) throws {
        try onWrite(data.count)
        lock.lock()
        defer { lock.unlock() }
        while stalls && !closed { lock.wait() }
        if closed { throw Fail("closed") }
        written.append(data)
    }

    func finishFile() throws {
        let (index, last) = locked {
            finishedFiles += 1
            return (finishedFiles - 1, finishedFiles == opened.count)
        }
        guard answers else { return }
        send(.completed(file: index))
        if last { send(.finished(ok: true)) }
    }

    func close() {
        lock.lock()
        closed = true
        lock.broadcast()
        lock.unlock()
    }

    func send(_ event: Taildrop.SendEvent) { locked { events }?(event) }

    var isClosed: Bool { locked { closed } }
    var bytes: Int { locked { written.count } }

    private func locked<T>(_ body: () -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body()
    }
}

private final class States: @unchecked Sendable {
    private let lock = NSLock()
    private var all: [Taildrop.SendState] = []
    let ended = XCTestExpectation(description: "ended")
    func add(_ s: Taildrop.SendState) {
        lock.withLock { all.append(s) }
        if s.end != nil { ended.fulfill() }
    }
    var list: [Taildrop.SendState] { lock.withLock { all } }
}

private final class Flag: @unchecked Sendable {
    private let lock = NSLock()
    private var on = true
    var value: Bool {
        get { lock.withLock { on } }
        set { lock.withLock { on = newValue } }
    }
}

final class TaildropSendTests: XCTestCase {
    private var folder: URL!

    override func setUpWithError() throws {
        folder = FileManager.default.temporaryDirectory.appending(path: "send-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    }

    override func tearDown() { try? FileManager.default.removeItem(at: folder) }

    private func file(_ name: String, _ bytes: Int, said: Int? = nil) throws -> Taildrop.SendFile {
        let url = folder.appending(path: UUID().uuidString)
        try Data((0..<bytes).map { UInt8(truncatingIfNeeded: $0) }).write(to: url)
        return .init(handle: try FileHandle(forReadingFrom: url), name: name, size: Int64(said ?? bytes))
    }

    private func job(_ files: [Taildrop.SendFile], _ wire: FakeWire, _ states: States, stall: TimeInterval = 20, senderID: String = "sender",
                     valid: @escaping @Sendable () -> Bool = { true }) -> Taildrop.SendJob {
        .init(uid: 501, peer: "n1", senderID: senderID, files: files, wire: wire, chunk: 1000, stall: stall, valid: valid) { states.add($0) }
    }

    /// Runs a send to its end and returns how it ended.
    @discardableResult
    private func run(_ job: Taildrop.SendJob, _ states: States) async -> Taildrop.SendEnd? {
        job.start()
        await fulfillment(of: [states.ended], timeout: 10)
        return states.list.last?.end
    }

    private func closed(_ handle: FileHandle) -> Bool { fcntl(handle.fileDescriptor, F_GETFD) == -1 }

    private func waitUntil(_ what: @escaping () -> Bool) async throws {
        for _ in 0..<500 where !what() { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertTrue(what())
    }

    func testAllFilesArriveAndTheHandlesClose() async throws {
        let wire = FakeWire(), states = States()
        let files = [try file("a.txt", 2500), try file("empty", 0), try file("b", 1000)]
        let fds = files.map { $0.handle.fileDescriptor }
        let end = await run(job(files, wire, states), states)
        XCTAssertEqual(end, .sent)
        XCTAssertEqual(wire.bytes, 3500)
        XCTAssertEqual(wire.finishedFiles, 3)
        XCTAssertEqual(states.list.last, .init(sent: 3500, total: 3500, end: .sent))
        try await waitUntil { wire.isClosed && fds.allSatisfy { fcntl($0, F_GETFD) == -1 } }
    }

    func testOneSendGivesDuplicateFilesSeparateNamesThatFit() async throws {
        let wire = FakeWire(), states = States()
        let long = String(repeating: "é", count: 98) + ".zip"
        let names = ["a.txt", "a (2).txt", "A.txt", long, long]
        let files = try names.map { try file($0, 1) }
        let end = await run(job(files, wire, states), states)
        XCTAssertEqual(end, .sent)
        let sent = wire.opened.map(\.name)
        XCTAssertEqual(Array(sent.prefix(3)), ["a.txt", "a (2).txt", "A (3).txt"])
        XCTAssertEqual(sent[3], long)
        XCTAssertTrue(sent[4].hasSuffix(" (2).zip"))
        XCTAssertTrue(sent.allSatisfy { Taildrop.nameOK($0) && $0.utf8.count <= 200 })
    }

    func testTheSendLeavesRoomForTheActualTemporaryEnding() async throws {
        let wire = FakeWire(), states = States()
        let senderID = String(repeating: "s", count: 60)
        let long = String(repeating: "é", count: 98) + ".zip"
        let files = try (1...12).map { _ in try file(long, 1) }
        let end = await run(job(files, wire, states, senderID: senderID), states)
        XCTAssertEqual(end, .sent)
        let sent = wire.opened.map(\.name)
        XCTAssertEqual(Set(sent).count, files.count)
        XCTAssertTrue(sent.last?.hasSuffix(" (12).zip") == true)
        XCTAssertTrue(sent.allSatisfy { "\($0).\(senderID).partial".utf8.count <= 255 })
    }

    func testProgressCountsAllFilesAndNothingComesAfterTheEnd() async throws {
        let wire = FakeWire(), states = States()
        wire.onWrite = { _ in wire.send(.progress(file: 1, sent: 400)) }
        wire.onOpen = {}
        let j = job([try file("a", 100), try file("b", 900)], wire, states)
        await run(j, states)
        wire.send(.progress(file: 1, sent: 900))
        XCTAssertEqual(states.list.first?.sent, 500)
        XCTAssertEqual(states.list.last?.end, .sent)
        XCTAssertEqual(states.list.filter { $0.end != nil }.count, 1)
    }

    func testCancelBeforeAnyByteIsCancelled() async throws {
        let wire = FakeWire(), states = States(), gate = DispatchSemaphore(value: 0)
        wire.onOpen = { gate.wait() }
        let j = job([try file("a", 100)], wire, states)
        j.start()
        j.cancel()
        gate.signal()
        await fulfillment(of: [states.ended], timeout: 10)
        XCTAssertEqual(states.list.last?.end, .cancelled)
        try await Task.sleep(for: .milliseconds(100))
        XCTAssertEqual(wire.bytes, 0)
        XCTAssertEqual(wire.finishedFiles, 0)
    }

    func testCancelWhileAChunkIsBeingWrittenReturnsAtOnceAndMayHaveArrived() async throws {
        let wire = FakeWire(), states = States()
        wire.stalls = true
        let writing = expectation(description: "writing")
        writing.assertForOverFulfill = false
        wire.onWrite = { _ in writing.fulfill() }
        let files = [try file("a", 5000)]
        let fd = files[0].handle.fileDescriptor
        let j = job(files, wire, states)
        j.start()
        await fulfillment(of: [writing], timeout: 10)
        let began = ContinuousClock.now
        j.cancel()
        XCTAssertLessThan(ContinuousClock.now - began, .seconds(1))
        XCTAssertEqual(states.list.last?.end, .stopped)
        // The close frees the write, and the send's thread closes its own handle.
        try await waitUntil { wire.isClosed && fcntl(fd, F_GETFD) == -1 }
    }

    func testOffBetweenTwoChunksStopsBeforeTheNext() async throws {
        let wire = FakeWire(), states = States(), allowed = Flag()
        wire.onWrite = { _ in allowed.value = false }
        let end = await run(job([try file("a", 5000)], wire, states, valid: { allowed.value }), states)
        XCTAssertEqual(end, .stopped)
        XCTAssertEqual(wire.bytes, 1000)
        XCTAssertEqual(wire.finishedFiles, 0)
    }

    func testAStalledWriteEndsAndClosesEverything() async throws {
        let wire = FakeWire(), states = States()
        wire.stalls = true
        let files = [try file("a", 5000)]
        let fd = files[0].handle.fileDescriptor
        let end = await run(job(files, wire, states, stall: 0.3), states)
        XCTAssertEqual(end, .stopped)
        try await waitUntil { wire.isClosed && fcntl(fd, F_GETFD) == -1 }
    }

    func testAnOpenThatHangsEndsAtTheTimeLimit() async throws {
        let wire = FakeWire(), states = States(), gate = DispatchSemaphore(value: 0)
        wire.onOpen = { gate.wait() }
        let end = await run(job([try file("a", 10)], wire, states, stall: 0.3), states)
        XCTAssertEqual(end, .failed)
        gate.signal()
        // The session that arrived too late is closed unused.
        try await waitUntil { wire.isClosed }
        XCTAssertEqual(wire.bytes, 0)
    }

    func testADeviceThatNeverAnswersEnds() async throws {
        let wire = FakeWire(), states = States()
        wire.answers = false
        let end = await run(job([try file("a", 10)], wire, states, stall: 0.3), states)
        XCTAssertEqual(end, .stopped)
    }

    func testAFailureHalfway() async throws {
        let wire = FakeWire(), states = States()
        wire.onWrite = { _ in if wire.bytes >= 2000 { throw Fail("broken") } }
        let end = await run(job([try file("a", 5000)], wire, states), states)
        XCTAssertEqual(end, .stopped)
    }

    func testARefusalBeforeAnyByteIsAFailure() async throws {
        let wire = FakeWire(), states = States()
        wire.onOpen = { throw Fail("refused") }
        let end = await run(job([try file("a", 5000)], wire, states), states)
        XCTAssertEqual(end, .failed)
    }

    func testSuccessBeforeEveryByteWentIsAFailure() async throws {
        let wire = FakeWire(), states = States()
        wire.onWrite = { _ in wire.send(.finished(ok: true)) }
        let end = await run(job([try file("a", 5000)], wire, states), states)
        XCTAssertEqual(end, .stopped)
    }

    func testAnAnswerThatComesTwiceEndsOnce() async throws {
        let wire = FakeWire(), states = States()
        let end = await run(job([try file("a", 10)], wire, states), states)
        wire.send(.finished(ok: false))
        wire.send(.finished(ok: true))
        XCTAssertEqual(end, .sent)
        XCTAssertEqual(states.list.filter { $0.end != nil }.count, 1)
    }

    func testAFileThatChangedSizeFails() async throws {
        for said in [3000, 7000] {
            let wire = FakeWire(), states = States()
            let end = await run(job([try file("a", 5000, said: said)], wire, states), states)
            XCTAssertEqual(end, .failed, "said \(said)")
            XCTAssertLessThanOrEqual(wire.bytes, said)
            XCTAssertEqual(wire.finishedFiles, 0)
        }
    }

    func testOneSendAtATime() async throws {
        let slot = Taildrop.SendSlot(), states = States(), wire = FakeWire()
        wire.stalls = true
        let first = job([try file("a", 5000)], wire, states)
        let second = job([try file("b", 10)], FakeWire(), States())
        XCTAssertTrue(slot.take(first))
        first.start()
        XCTAssertFalse(slot.take(second))
        slot.cancel(502)
        XCTAssertFalse(first.isOver, "another user's Off leaves it")
        slot.cancel(501)
        XCTAssertTrue(first.isOver)
        XCTAssertTrue(slot.take(second))
    }

    func testOffAndCancelEndIt() async throws {
        let slot = Taildrop.SendSlot(), states = States(), wire = FakeWire()
        wire.stalls = true
        let j = job([try file("a", 5000)], wire, states)
        XCTAssertTrue(slot.take(j))
        j.start()
        try await Task.sleep(for: .milliseconds(100))
        slot.cancel()
        await fulfillment(of: [states.ended], timeout: 10)
        XCTAssertNotEqual(states.list.last?.end, .sent)
    }

    func testAdmission() throws {
        let files = [try file("a", 10)]
        let devices = [Taildrop.SendTarget(id: "n1", online: true, canReceive: true),
                       .init(id: "off", online: false, canReceive: true), .init(id: "no", online: true, canReceive: false)]
        func refusal(uid: uid_t = 501, owner: uid_t? = 501, engine: Int? = 3, choice: Taildrop.State = .on(.init()),
                     peer: String = "n1", devices list: [Taildrop.SendTarget]?? = nil, files given: [Taildrop.SendFile]? = nil) -> Taildrop.SendRefusal? {
            Taildrop.refusal(uid: uid, owner: owner, engine: engine, choice: choice, peer: peer,
                             devices: list ?? devices, files: given ?? files)
        }
        XCTAssertNil(refusal())
        XCTAssertEqual(refusal(choice: .off), .off)
        XCTAssertEqual(refusal(choice: .unknown), .off)
        XCTAssertEqual(refusal(uid: 502), .notRunning)
        XCTAssertEqual(refusal(owner: nil), .notRunning)
        XCTAssertEqual(refusal(engine: nil), .notRunning)
        for peer in ["off", "no", "gone", ""] { XCTAssertEqual(refusal(peer: peer), .noTarget, peer) }
        XCTAssertEqual(refusal(devices: .some(nil)), .noTarget)
        XCTAssertEqual(refusal(files: []), .badFiles)
        XCTAssertEqual(refusal(files: [try file("../a", 1)]), .badFiles)
        XCTAssertEqual(refusal(files: [try file("a", 5, said: 6)]), .badFiles)
        let directory = FileHandle(fileDescriptor: open(folder.path, O_RDONLY), closeOnDealloc: true)
        XCTAssertEqual(refusal(files: [.init(handle: directory, name: "d", size: 0)]), .badFiles)
        XCTAssertEqual(refusal(files: Array(repeating: files[0], count: Taildrop.sendLimit + 1)), .badFiles)
    }

    /// The interface both ends use lets a list of open files cross.
    func testFileHandlesCrossXPC() async throws {
        let interface = CommandInterface.make()
        let classes = interface.classes(for: #selector(CommandXPCProtocol.sendFiles(_:names:sizes:peer:reply:)), argumentIndex: 0, ofReply: false)
        XCTAssertTrue((classes as NSSet).contains(FileHandle.self))
        let service = HandleService(), listener = NSXPCListener.anonymous()
        listener.delegate = service
        listener.resume()
        defer { listener.invalidate() }
        let connection = NSXPCConnection(listenerEndpoint: listener.endpoint)
        connection.remoteObjectInterface = HandleService.interface()
        connection.resume()
        defer { connection.invalidate() }
        let chosen = try file("a", 5)
        let read = expectation(description: "read")
        let proxy = try XCTUnwrap(connection.remoteObjectProxyWithErrorHandler { _ in } as? any HandleReading)
        proxy.read([chosen.handle]) { data in
            XCTAssertEqual(data, Data([0, 1, 2, 3, 4]))
            read.fulfill()
        }
        await fulfillment(of: [read], timeout: 10)
    }

    func testNames() {
        for good in ["a.txt", "holiday (2).zip", "👩‍👩‍👧.jpg", ".hidden"] { XCTAssertTrue(Taildrop.nameOK(good), good) }
        for bad in ["", ".", "..", "a/b", "a\\b", " a", "a\u{202E}gpj.exe", "a\n", "x.partial", "x.DELETED", String(repeating: "é", count: 128)] {
            XCTAssertFalse(Taildrop.nameOK(bad), bad)
            XCTAssertTrue(Taildrop.nameOK(Taildrop.sendName(bad)), bad)
        }
        XCTAssertEqual(Taildrop.sendName("a.txt"), "a.txt")
        XCTAssertEqual(Taildrop.sendName("x.partial"), "x.partial_")
        let long = Taildrop.sendName(String(repeating: "é", count: 120) + ".zip")
        XCTAssertLessThanOrEqual(long.utf8.count, 200)
        XCTAssertTrue(long.hasSuffix("é.zip"))
    }
}

@objc private protocol HandleReading {
    func read(_ files: [FileHandle], reply: @escaping @Sendable (Data) -> Void)
}

private final class HandleService: NSObject, NSXPCListenerDelegate, HandleReading {
    /// Built as `CommandInterface` builds it.
    static func interface() -> NSXPCInterface {
        let interface = NSXPCInterface(with: HandleReading.self)
        interface.setClasses(NSSet(array: [NSArray.self, FileHandle.self]) as! Set<AnyHashable>,
                             for: #selector(HandleReading.read(_:reply:)), argumentIndex: 0, ofReply: false)
        return interface
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection c: NSXPCConnection) -> Bool {
        c.exportedInterface = Self.interface()
        c.exportedObject = self
        c.resume()
        return true
    }

    func read(_ files: [FileHandle], reply: @escaping @Sendable (Data) -> Void) {
        var buffer = [UInt8](repeating: 0, count: 16)
        let n = buffer.withUnsafeMutableBytes { pread(files.first?.fileDescriptor ?? -1, $0.baseAddress, $0.count, 0) }
        reply(Data(buffer.prefix(max(n, 0))))
    }
}
