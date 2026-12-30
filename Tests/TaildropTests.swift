import Darwin
import Synchronization
import XCTest

/// "Send and receive files": off is today's config, the choice, the gate and the engine's inbox on a real folder.
final class TaildropTests: XCTestCase {

    func testServeOnlyShowsAnAddressWhileThatAppCanBeReached() {
        let entry = TailnetServe.Entry(port: 443, target: 3100, web: true, program: "/Tools/Page", on: true)
        var row = TailnetServe.Row(entry: entry, name: "Page", status: .init(Port: 443, State: "ready", Address: "https://page.example"), listening: .same)
        func shown() -> TailnetServe.Shown { row.shown(connected: true, paused: false) }
        XCTAssertEqual(shown(), .ready("https://page.example"))
        XCTAssertEqual(row.shown(connected: false, paused: true), .paused)
        XCTAssertEqual(row.shown(connected: false, paused: false), .disconnected)
        row.listening = .another
        XCTAssertEqual(shown(), .another)
        row.listening = .none
        XCTAssertEqual(shown(), .stopped)
        row.listening = .unknown
        XCTAssertEqual(shown(), .unknown)
        row.listening = .same
        row.status?.Address = nil
        XCTAssertEqual(shown(), .starting)
        row.status?.State = "needs-setup"
        XCTAssertEqual(shown(), .setup)
        row.status?.State = "starting"
        XCTAssertEqual(shown(), .starting)
        row.status?.State = "failed"
        XCTAssertEqual(shown(), .failed)
        row.status = nil
        XCTAssertEqual(shown(), .starting, "The app was found: only the engine has not answered yet")
        row.entry.on = false
        XCTAssertEqual(shown(), .off)
    }

    func testServeKeepsThePortEvenWhileOffAndSendsOnlyWhatIsOn() throws {
        let first = TailnetServe.Entry(port: 443, target: 3100, web: true, program: "/Example.app/Contents/MacOS/Page", on: false)
        let second = TailnetServe.Entry(port: 3200, target: 3200, web: false, program: "/Tools/Notes", on: true)
        XCTAssertEqual(first.name, "Example")
        XCTAssertEqual(second.name, "Notes")
        XCTAssertEqual(TailnetServe.port(3100, web: true, in: []), 443)
        XCTAssertEqual(TailnetServe.port(3100, web: false, in: []), 3100)
        XCTAssertEqual(TailnetServe.port(3200, web: true, in: [first]), 3200)
        XCTAssertNil(TailnetServe.port(3100, web: false, in: [first]))
        XCTAssertEqual(TailnetServe.json([first]), "[]")
        var web = first
        web.on = true
        let data = Data(TailnetServe.json([web, second]).utf8)
        let rules = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [[String: Any]])
        XCTAssertEqual(rules.count, 2)
        XCTAssertEqual(rules.first?["Port"] as? Int, 443)
        XCTAssertEqual(rules.first?["Target"] as? Int, 3100)
        XCTAssertEqual(rules.first?["Mode"] as? String, "web")
        XCTAssertEqual(rules.last?["Mode"] as? String, "tcp")
        XCTAssertFalse(TailnetServe.json([web, second]).contains("Notes"))
        XCTAssertEqual(Taildrop.Record(serve: [web]).noting(node: "one")?.serve, [web])
        XCTAssertNil(Taildrop.Record(node: "one", serve: [web]).noting(node: "two"))
    }

    func testServeRefusesTheWholeListWhenOneEntryIsWrong() {
        let list = (1024..<1040).map { TailnetServe.Entry(port: $0, target: $0, web: false, program: "/Tools/Notes", on: true) }
        XCTAssertTrue(TailnetServe.valid(list))
        XCTAssertNil(TailnetServe.port(65535, web: true, in: list))
        XCTAssertEqual(TailnetServe.port(65535, web: false, in: []), 65535)
        XCTAssertFalse(TailnetServe.valid(list + [.init(port: 1040, target: 1040, web: false, program: "/Tools/Page", on: true)]))
        var bad = list[0]
        bad.port = 443
        XCTAssertFalse(TailnetServe.valid([bad]))
        bad.web = true
        XCTAssertFalse(TailnetServe.valid([bad, list[0]]))
        bad.program = "/sbin/launchd"
        XCTAssertEqual(TailnetServe.json([list[1], bad]), "[]")
        for target in [0, 1023, 65536, Int.max] {
            XCTAssertNil(TailnetServe.port(target, web: true, in: []))
            XCTAssertEqual(TailnetServe.check(target, in: [], owner: uid, listeners: []), .invalid)
        }
    }

    private let uid: uid_t = 501

    // MARK: Configuration

    private func input(reach: Bool, exit: Bool = false, defaultExit: Bool = false, files: Bool, offer: Bool = false) -> Compiler.Input {
        var setup = Setup(routes: [], defaultRoute: DIRECT)
        setup.home.tailscale = reach
        if exit {
            let route = Route(id: "ts-exit", tsExit: "100.64.0.5")
            setup.routes.append(route)
            if defaultExit { setup.defaultRoute = route.id }
        }
        var input = Compiler.Input(setup: setup, links: [:], apps: [:], selfPattern: Compiler.pattern(forPath: "/Applications/unbraid.app"), probe: nil)
        input.taildrop = files
        input.exitNode = offer
        return input
    }

    private func compile(_ input: Compiler.Input) throws -> String { try Compiler.compile(input) }

    private func endpoint(_ config: String) throws -> [String: Any]? {
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(config.utf8)) as? [String: Any])
        return (root["endpoints"] as? [[String: Any]])?.first { $0["type"] as? String == "tailscale" }
    }

    func testOffIsTodaysConfigInEverySetup() throws {
        for reach in [false, true] {
            for exit in [false, true] {
                for defaultExit in [false, true] {
                    var untouched = input(reach: reach, exit: exit, defaultExit: defaultExit, files: false)
                    untouched.taildrop = Compiler.Input(setup: untouched.setup, links: [:], apps: [:], selfPattern: "").taildrop
                    let off = try compile(input(reach: reach, exit: exit, defaultExit: defaultExit, files: false))
                    XCTAssertEqual(off, try compile(untouched))
                    XCTAssertFalse(off.contains("taildrop"), "reach \(reach) exit \(exit)")
                    XCTAssertFalse(ConfigVet.receivesFiles(off))
                    XCTAssertEqual(try ConfigVet.taildrop(off, allowed: false), off)
                    XCTAssertFalse(try ConfigVet.owned(off, by: uid).contains("taildrop"), "No inbox folder is named")
                }
            }
        }
    }

    func testOnAsksForFilesOnlyWithReachYourTailnet() throws {
        let off = try compile(input(reach: true, files: false))
        let on = try compile(input(reach: true, files: true))
        var ts = try XCTUnwrap(endpoint(on))
        XCTAssertEqual(ts["taildrop_receive"] as? Bool, true)
        XCTAssertEqual(ts["taildrop_min_free_bytes"] as? Int, 1 << 30)
        ts["taildrop_receive"] = nil
        ts["taildrop_min_free_bytes"] = nil
        XCTAssertEqual(ts as NSDictionary, try XCTUnwrap(endpoint(off)) as NSDictionary, "Nothing else changes")
        XCTAssertTrue(ConfigVet.receivesFiles(on))
        XCTAssertEqual(try ConfigVet.check(on), on)
        // An exit node alone: the same config as off.
        XCTAssertEqual(try compile(input(reach: false, exit: true, files: true)),
                       try compile(input(reach: false, exit: true, files: false)))
    }

    func testTheExtensionNamesEachUsersFolderAndAStaleCopyTakesNothing() throws {
        let on = try compile(input(reach: true, files: true))
        let owned = try ConfigVet.owned(on, by: uid)
        XCTAssertEqual(try XCTUnwrap(endpoint(owned))["taildrop_directory"] as? String, "taildrop-501")
        XCTAssertEqual(try ConfigVet.taildrop(on, allowed: true), on)
        let stripped = try ConfigVet.taildrop(on, allowed: false)
        XCTAssertFalse(stripped.contains("taildrop"))
        XCTAssertFalse(ConfigVet.receivesFiles(stripped))
        XCTAssertEqual(try XCTUnwrap(endpoint(ConfigVet.owned(stripped, by: uid))) as NSDictionary,
                       try XCTUnwrap(endpoint(ConfigVet.owned(compile(input(reach: true, files: false)), by: uid))) as NSDictionary)
    }

    func testAnyOtherSpellingOfTheOptionIsRefused() throws {
        let on = try compile(input(reach: true, files: true))
        func changed(_ edit: (inout [String: Any]) -> Void) throws -> String {
            var root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(on.utf8)) as? [String: Any])
            var endpoints = try XCTUnwrap(root["endpoints"] as? [[String: Any]])
            let i = try XCTUnwrap(endpoints.firstIndex { $0["type"] as? String == "tailscale" })
            edit(&endpoints[i])
            root["endpoints"] = endpoints
            return String(decoding: try JSONSerialization.data(withJSONObject: root, options: [.withoutEscapingSlashes, .sortedKeys]), as: UTF8.self)
        }
        for (edit, why) in [({ (o: inout [String: Any]) in o["taildrop_min_free_bytes"] = 1 }, "a lower floor"),
                            ({ o in o["taildrop_min_free_bytes"] = nil }, "no floor"),
                            ({ o in o["taildrop_receive"] = nil }, "a floor alone"),
                            ({ o in o["taildrop_receive"] = 1 }, "not a flag"),
                            ({ o in o["taildrop_directory"] = "/Users/Shared" }, "a folder of the app's choosing")] as [((inout [String: Any]) -> Void, String)] {
            XCTAssertThrowsError(try ConfigVet.check(changed(edit)), why)
        }
    }

    func testTheShippedEngineTakesTheConfigAsTheExtensionRunsIt() throws {
        guard let engine = try ProviderFixtures.engine() else { throw XCTSkip("No engine program (tools/build-cli.sh)") }
        let on = try Compiler.compile(input(reach: true, files: true))
        XCTAssertNil(ProviderFixtures.engineRefusal(try ConfigVet.owned(on, by: uid), engine))
    }

    // MARK: The choice

    /// The sealed store as the extension has it, which can be made to fail.
    private final class Disk: @unchecked Sendable {
        var files: [String: Data] = [:]
        var writes = true, reads = true
        func choices(name: @escaping @Sendable (uid_t) -> String = { "files-\($0)" }) -> Taildrop.Choices {
            Taildrop.Choices(read: { [self] in
                guard reads else { throw CocoaError(.fileReadNoPermission) }
                return files[$0]
            }, write: { [self] in
                guard writes else { return false }
                files[$0] = $1
                return true
            }, name: name)
        }
    }

    func testOffByDefaultPerUserAndALaterOffAlwaysWins() {
        let choices = Disk().choices()
        XCTAssertEqual(choices.state(uid), .off)
        XCTAssertTrue(choices.turnOn(uid, at: 10))
        XCTAssertTrue(choices.isOn(uid))
        XCTAssertEqual(choices.state(502), .off, "Another user")
        XCTAssertEqual(choices.off(uid, at: 20, close: {
            XCTAssertEqual(choices.state(self.uid), .off, "Off before anything is written")
            XCTAssertFalse(choices.turnOn(self.uid, at: 19), "Decided before the Off")
        }, delete: {}), true)
        XCTAssertFalse(choices.turnOn(uid, at: 20))
        XCTAssertEqual(choices.state(uid), .off)
        XCTAssertTrue(choices.turnOn(uid, at: 21))
    }

    func testAnOnAcceptedInTheMiddleOfAnOffStandsAsAWhole() {
        let choices = Disk().choices()
        XCTAssertTrue(choices.turnOn(uid, at: 10))
        var deleted = false
        // The On lands between the Off's first step and its removal, where the extension closes the gate.
        XCTAssertNil(choices.off(uid, at: 20, close: { XCTAssertTrue(choices.turnOn(uid, at: 30)) }, delete: { deleted = true }))
        XCTAssertTrue(choices.isOn(uid), "The older Off takes nothing of the newer On")
        XCTAssertFalse(deleted)
        XCTAssertEqual(choices.off(uid, at: 40, close: {}, delete: { deleted = true }), true)
        XCTAssertTrue(deleted)
        XCTAssertEqual(choices.state(uid), .off)
    }

    func testAnOlderOffArrivingLateChangesNothing() {
        let choices = Disk().choices()
        XCTAssertTrue(choices.turnOn(uid, at: 30))
        XCTAssertNil(choices.off(uid, at: 20, close: { XCTFail("The newer On's gate stays") }, delete: { XCTFail("Nothing of it goes") }))
        XCTAssertTrue(choices.isOn(uid))
        choices.whileOff(uid) { XCTFail("Nor does the sweep") }
    }

    func testAnOffIsClosedAndReadsOffBeforeAnythingIsDeleted() {
        let choices = Disk().choices()
        XCTAssertTrue(choices.turnOn(uid, at: 1))
        var steps: [String] = []
        _ = choices.off(uid, at: 2, close: { steps.append("close \(choices.isOn(uid))") },
                        delete: { steps.append("delete \(choices.isOn(uid))") })
        XCTAssertEqual(steps, ["close false", "delete false"])
        choices.whileOff(uid) { steps.append("sweep") }
        XCTAssertTrue(choices.turnOn(uid, at: 3))
        choices.whileOff(uid) { XCTFail("Never deleted while on") }
        XCTAssertEqual(steps.last, "sweep")
    }

    func testAChoiceThatCouldNotBeSavedOrTakenBackReadsOff() {
        let disk = Disk(), choices = disk.choices()
        disk.writes = false
        XCTAssertFalse(choices.turnOn(uid, at: 1))
        XCTAssertEqual(choices.state(uid), .off)
        disk.writes = true
        XCTAssertTrue(choices.turnOn(uid, at: 2))
        disk.writes = false
        XCTAssertEqual(choices.off(uid, at: 3, close: {}, delete: {}), false)
        XCTAssertEqual(choices.state(uid), .off, "The record is still on disk")
    }

    func testAStoreThatCannotBeReadIsUnknownNotOff() {
        let disk = Disk(), choices = disk.choices()
        XCTAssertTrue(choices.turnOn(uid, at: 1))
        disk.reads = false
        XCTAssertEqual(choices.state(uid), .unknown)
        XCTAssertFalse(choices.isOn(uid))
    }

    func testAChoiceMadeForAnotherNodeGoes() {
        let choices = Disk().choices()
        XCTAssertTrue(choices.noting(uid, identity: "a"), "Off: nothing to drop")
        XCTAssertTrue(choices.turnOn(uid, at: 1))
        XCTAssertTrue(choices.noting(uid, identity: "a"))
        XCTAssertEqual(choices.state(uid), .on(.init(node: "a")))
        XCTAssertFalse(choices.noting(uid, identity: "b"))
        XCTAssertEqual(choices.state(uid), .off)
    }

    // MARK: The gate

    func testTheGateOpensOnlyForTheRunningEngineCompiledWithTheChoice() {
        let on = Taildrop.State.on(.init())
        XCTAssertTrue(Taildrop.mayOpen(owner: uid, engine: 3, compiled: 3, choice: on))
        XCTAssertFalse(Taildrop.mayOpen(owner: nil, engine: 3, compiled: 3, choice: on))
        XCTAssertFalse(Taildrop.mayOpen(owner: uid, engine: nil, compiled: nil, choice: on), "Halfway through a start")
        XCTAssertFalse(Taildrop.mayOpen(owner: uid, engine: 4, compiled: 3, choice: on), "Another engine")
        XCTAssertFalse(Taildrop.mayOpen(owner: uid, engine: 3, compiled: nil, choice: on), "Compiled without it")
        XCTAssertFalse(Taildrop.mayOpen(owner: uid, engine: 3, compiled: 3, choice: .off))
        XCTAssertFalse(Taildrop.mayOpen(owner: uid, engine: 3, compiled: 3, choice: .unknown))
    }

    func testAnyCloseSinceTheTicketWins() {
        let log = Mutex<[Bool]>([])
        let gate = Taildrop.Gate { open in log.withLock { $0.append(open) } }
        let first = gate.ticket()
        gate.close()
        XCTAssertFalse(gate.open(first))
        XCTAssertEqual(log.withLock { $0 }, [false])
        XCTAssertTrue(gate.open(gate.ticket()))
        gate.close()
        XCTAssertEqual(log.withLock { $0 }, [false, true, false])
    }

    func testOnlyTheOwnerOfTheRunningEngineIsServed() {
        let on = Taildrop.State.on(.init())
        XCTAssertTrue(Taildrop.mayServe(uid, owner: uid, choice: on))
        XCTAssertFalse(Taildrop.mayServe(uid, owner: 502, choice: on))
        XCTAssertFalse(Taildrop.mayServe(uid, owner: nil, choice: on))
        XCTAssertFalse(Taildrop.mayServe(uid, owner: uid, choice: .off))
        XCTAssertFalse(Taildrop.mayServe(uid, owner: uid, choice: .unknown))
    }

    // MARK: The inbox

    private var folder: URL!

    override func setUpWithError() throws {
        folder = FileManager.default.temporaryDirectory.appending(path: "inbox-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    }

    override func tearDown() { try? FileManager.default.removeItem(at: folder) }

    private func put(_ name: String, _ text: String = "x", age: TimeInterval = 0) throws {
        let url = folder.appending(path: name)
        try Data(text.utf8).write(to: url)
        try FileManager.default.setAttributes([.modificationDate: Date(timeIntervalSinceNow: -age)], ofItemAtPath: url.path)
    }

    private var names: Set<String> { Set((try? FileManager.default.contentsOfDirectory(atPath: folder.path)) ?? []) }

    func testOnlyFinishedPlainFilesAreOfferedOldestFirst() throws {
        let inbox = Taildrop.Inbox(directory: folder)
        try put("new.txt", age: 10)
        try put("old.txt", age: 100)
        try put("half.zip.abc.partial")
        try put("gone.txt")
        try put("gone.txt.deleted")
        try FileManager.default.createDirectory(at: folder.appending(path: "folder"), withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: folder.appending(path: "link"), withDestinationURL: folder.appending(path: "old.txt"))
        XCTAssertEqual(inbox.finished().map(\.name), ["old.txt", "new.txt"])
        let first = try XCTUnwrap(inbox.next(skip: []))
        XCTAssertEqual(first.name, "old.txt")
        XCTAssertEqual(inbox.next(skip: [first.id])?.name, "new.txt", "One the app can't take now doesn't block the rest")
        XCTAssertEqual(try inbox.open(first)?.readToEnd(), Data("x".utf8))
    }

    func testTheHandleIsReadOnlyAndOfTheFileThatWasListed() throws {
        let inbox = Taildrop.Inbox(directory: folder)
        try put("a.txt", "one")
        let entry = try XCTUnwrap(inbox.next(skip: []))
        let handle = try XCTUnwrap(inbox.open(entry))
        XCTAssertThrowsError(try handle.write(contentsOf: Data("y".utf8)))
        try FileManager.default.removeItem(at: folder.appending(path: "a.txt"))
        try FileManager.default.createSymbolicLink(at: folder.appending(path: "a.txt"), withDestinationURL: URL(filePath: "/etc/hosts"))
        XCTAssertNil(inbox.open(entry), "A link in its place is never followed")
    }

    func testRemovingTakesOnlyTheVeryFileThatWasOffered() throws {
        let inbox = Taildrop.Inbox(directory: folder)
        try put("a.txt", "one", age: 50)
        let offered = try XCTUnwrap(inbox.next(skip: []))
        try FileManager.default.removeItem(at: folder.appending(path: "a.txt"))
        try put("a.txt", "another file")
        XCTAssertFalse(inbox.remove(offered.id))
        XCTAssertEqual(names, ["a.txt"])
        XCTAssertTrue(inbox.remove(try XCTUnwrap(inbox.next(skip: [])).id))
        XCTAssertEqual(names, [])
    }

    func testPurgeEmptiesTheFolderAndKeepsIt() throws {
        try put("a.txt")
        try put("b.partial")
        XCTAssertTrue(Taildrop.Inbox(directory: folder).purge())
        XCTAssertEqual(names, [])
        XCTAssertTrue(FileManager.default.fileExists(atPath: folder.path))
        XCTAssertTrue(Taildrop.Inbox(directory: folder.appending(path: "none")).purge(), "No folder is an empty one")
    }

    func testAFileNobodyTookGoesAfterADayAndIsCounted() throws {
        let inbox = Taildrop.Inbox(directory: folder)
        try put("old.txt", age: 24 * 3600 + 60)
        try put("left.abc.partial", age: 24 * 3600 + 60)
        try put("new.txt", age: 3600)
        XCTAssertEqual(inbox.expire(now: Date()), 1, "Only a finished file was lost")
        XCTAssertEqual(names, ["new.txt"])
    }

    // MARK: Writing into Downloads

    private func source(_ text: String) throws -> (FileHandle, Int64) {
        let url = folder.appending(path: "source-\(UUID().uuidString)")
        try Data(text.utf8).write(to: url)
        let handle = try FileHandle(forReadingFrom: url)
        try FileManager.default.removeItem(at: url)
        return (handle, Int64(text.utf8.count))
    }

    private var downloads: URL {
        let url = folder.appending(path: "Downloads")
        try? FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    private var saved: [String] { ((try? FileManager.default.contentsOfDirectory(atPath: downloads.path)) ?? []).sorted() }

    private func save(_ text: String, as name: String, disk: FileSave.Disk = .init(), size: Int64? = nil,
                      stop: @Sendable () -> Bool = { false }) throws -> Result<String, FileSave.Failure> {
        let (handle, count) = try source(text)
        return FileSave.save(handle, name: name, size: size ?? count, into: downloads, disk: disk, stop: stop)
    }

    func testAHostileNameBecomesAPlainOne() {
        XCTAssertEqual(FileSave.cleanName("../../.ssh/authorized_keys"), "_.._.ssh_authorized_keys")
        XCTAssertEqual(FileSave.cleanName(".hidden"), "hidden")
        XCTAssertEqual(FileSave.cleanName(" . .. evil"), "evil")
        XCTAssertEqual(FileSave.cleanName("invoice\u{202E}fdp.command"), "invoicefdp.command")
        XCTAssertEqual(FileSave.cleanName("a\u{0}b\nc\u{2028}d\u{FEFF}e:f\\g"), "abcde_f_g")
        XCTAssertEqual(FileSave.cleanName("👩\u{200D}💻.png"), "👩\u{200D}💻.png")
        for empty in ["", ".", "..", "\u{202E}", "   "] { XCTAssertEqual(FileSave.cleanName(empty), "file", empty) }
        let long = FileSave.cleanName(String(repeating: "é", count: 400) + ".jpg")
        XCTAssertLessThanOrEqual(long.utf8.count, 240)
        XCTAssertTrue(long.hasSuffix(".jpg"))
        XCTAssertLessThanOrEqual(FileSave.cleanName("x." + String(repeating: "y", count: 400)).utf8.count, 240)
        XCTAssertEqual(FileSave.numbered("a.tar.gz", 2), "a.tar (2).gz")
        XCTAssertEqual(FileSave.numbered("Makefile", 3), "Makefile (3)")
    }

    func testASavedFileIsWholeMarkedAsDownloadedAndNeverOverAnother() throws {
        try Data("mine".utf8).write(to: downloads.appending(path: "a.txt"))
        XCTAssertEqual(try save("theirs", as: "a.txt"), .success("a (2).txt"))
        XCTAssertEqual(try String(contentsOf: downloads.appending(path: "a.txt"), encoding: .utf8), "mine")
        let new = downloads.appending(path: "a (2).txt")
        XCTAssertEqual(try String(contentsOf: new, encoding: .utf8), "theirs")
        var mark = [UInt8](repeating: 0, count: 200)
        let n = getxattr(new.path, "com.apple.quarantine", &mark, mark.count, 0, 0)
        XCTAssertGreaterThan(n, 0, "macOS warns before a received program runs")
        XCTAssertTrue(String(decoding: mark.prefix(max(0, n)), as: UTF8.self).hasPrefix("0083;"))
        let mode = try XCTUnwrap(FileManager.default.attributesOfItem(atPath: new.path)[.posixPermissions] as? Int)
        XCTAssertEqual(mode, 0o644, "Never executable")
        XCTAssertEqual(saved, ["a (2).txt", "a.txt"], "No temporary file stays")
    }

    func testALinkInTheWayIsNeitherFollowedNorReplaced() throws {
        let outside = folder.appending(path: "outside")
        let link = downloads.appending(path: "a.txt")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: outside)
        XCTAssertEqual(try save("x", as: "a.txt"), .success("a (2).txt"))
        XCTAssertFalse(FileManager.default.fileExists(atPath: outside.path))
        XCTAssertEqual(try FileManager.default.destinationOfSymbolicLink(atPath: link.path), outside.path)
    }

    func testAFullDiskLeavesNothing() throws {
        var disk = FileSave.Disk()
        disk.free = { _ in Taildrop.floor + 3 }
        XCTAssertEqual(try save("four", as: "a", disk: disk), .failure(.noSpace), "The floor and the file don't fit")
        XCTAssertEqual(try save("abc", as: "a", disk: disk), .success("a"))
        disk.free = { _ in nil }
        XCTAssertEqual(try save("four", as: "b", disk: disk), .failure(.noSpace), "Unknown space is no space")
        // Room at the start, none left by the time it would show: someone else took it.
        let asked = Mutex(0)
        disk.free = { _ in asked.withLock { $0 += 1; return $0 == 1 ? Taildrop.floor + 100 : Taildrop.floor - 1 } }
        XCTAssertEqual(try save("four", as: "b", disk: disk), .failure(.noSpace))
        disk.free = { _ in Int64.max }
        disk.write = { _, _, _ in errno = ENOSPC; return -1 }
        XCTAssertEqual(try save("four", as: "b", disk: disk), .failure(.noSpace), "The disk fills while it copies")
        XCTAssertEqual(saved, ["a"])
    }

    func testAStopHalfwayLeavesNothing() throws {
        let calls = Mutex(0)
        let text = String(repeating: "x", count: 3 << 20)
        XCTAssertEqual(try save(text, as: "a", stop: { calls.withLock { $0 += 1; return $0 > 2 } }), .failure(.stopped))
        XCTAssertEqual(saved, [])
        // Also once everything is copied, right before it would show.
        calls.withLock { $0 = 0 }
        XCTAssertEqual(try save("x", as: "a", stop: { calls.withLock { $0 += 1; return $0 > 2 } }), .failure(.stopped))
        XCTAssertEqual(saved, [])
    }

    func testAFileOfAnotherSizeThanOfferedIsNotKept() throws {
        XCTAssertEqual(try save("abc", as: "a", size: 2), .failure(.failed))
        XCTAssertEqual(try save("abc", as: "a", size: 4), .failure(.failed))
        XCTAssertEqual(saved, [])
    }

    func testAFolderMacOSDoesNotOpenForUsIsSaidSo() throws {
        let url = downloads
        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: url.path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: url.path) }
        XCTAssertEqual(try save("x", as: "a"), .failure(.notAllowed))
    }

    func testOnlyOurOwnLeftoversAreSweptAway() throws {
        try Data().write(to: downloads.appending(path: FileSave.temporaryPrefix + "abc"))
        try Data().write(to: downloads.appending(path: ".other"))
        FileSave.sweep(downloads)
        XCTAssertEqual(saved, [".other"])
    }

    // MARK: What follows from a try

    func testASavedFileIsConfirmedAndNeverWrittenTwice() {
        var memory = ReceiveMemory()
        XCTAssertFalse(memory.already("1"))
        let next = memory.after(.success("a.txt"), id: "1", sender: "example-phone")
        XCTAssertEqual(next, .init(confirm: true, notice: .received(name: "a.txt", device: "example-phone")))
        XCTAssertTrue(memory.already("1"), "Asked again, it is only confirmed")
        XCTAssertEqual(next.notice?.title, "Received a.txt from example-phone")
        XCTAssertEqual(ReceiveNotice.received(name: "a.txt", device: "").title, "Received a.txt")
    }

    func testWhatCannotBeSavedIsSaidOnceAndLeftWithTheExtension() {
        var memory = ReceiveMemory()
        XCTAssertEqual(memory.after(.failure(.noSpace), id: "1", sender: ""), .init(skip: true, notice: .noSpace))
        XCTAssertEqual(memory.after(.failure(.noSpace), id: "1", sender: ""), .init(skip: true))
        XCTAssertEqual(memory.after(.failure(.failed), id: "2", sender: ""), .init(skip: true, notice: .unsaved))
        XCTAssertEqual(memory.after(.failure(.notAllowed), id: "3", sender: ""), .init(stop: true, notice: .notAllowed))
        XCTAssertEqual(memory.after(.failure(.notAllowed), id: "4", sender: ""), .init(stop: true))
        XCTAssertEqual(memory.after(.failure(.stopped), id: "5", sender: ""), .init(stop: true))
        XCTAssertFalse(memory.already("1"))
        _ = memory.after(.success("b"), id: "6", sender: "")
        XCTAssertEqual(memory.after(.failure(.notAllowed), id: "7", sender: "").notice, .notAllowed, "Said again once it had worked")
    }

    func testOnlyAnAnsweredNeighbourOnThisInterfaceNamesTheRouter() {
        func read(_ bytes: [UInt8], _ name: String = "en0") -> String? {
            let link: [UInt8] = [17, UInt8(AF_LINK), 0, 0, 0, 3, 6, 0, 101, 110, 48] + bytes
            let ip: [UInt8] = [16, UInt8(AF_INET), 0, 0, 10, 42, 0, 1]
            let record = NetworkMark.Record(flags: RTF_LLINFO, interface: name, addresses: [0: ip, 1: link])
            return NetworkMark.neighbour("10.42.0.1", on: "en0", neighbours: [record])
        }
        XCTAssertEqual(read([2, 1, 2, 3, 4, 5]), "02:01:02:03:04:05")
        XCTAssertNil(read([2, 1, 2, 3, 4, 5], "en1"))
        XCTAssertNil(read([0, 0, 0, 0, 0, 0]))
        XCTAssertNil(read([]))
    }

    func testOnlyTheSavedRouterOnTheRunningRangeOpensAfterTwoReadings() throws {
        let range = "10.42.0.0/24"
        let home = LocalNetworks.Seen(interface: "en0", range: range, mark: "a,b")
        let cafe = LocalNetworks.Seen(interface: "en0", range: range, mark: "c")
        let choice = try XCTUnwrap(LocalNetworks.select([range: .wifi], keeping: [], seen: [home]))
        XCTAssertNil(LocalNetworks.select([range: .wifi, "10.43.0.0/24": .ethernet], keeping: [], seen: [home]))
        XCTAssertEqual(LocalNetworks.select([range: .wifi], keeping: choice, seen: [cafe]), choice)
        XCTAssertEqual(LocalNetworks.here(choice, [.init(interface: "en1", range: range, mark: "b")]), [range])
        XCTAssertEqual(LocalNetworks.here(choice, [.init(interface: "en1", range: range, mark: "b,d")]), [], "A strange router beside one of home's")
        XCTAssertEqual(LocalNetworks.here(choice, [home, cafe]), [])
        // Another interface may hold the same addresses by another range: what is forwarded could leave there.
        let wider = LocalNetworks.Seen(interface: "en5", range: "10.42.0.0/16", mark: "c"), apart = LocalNetworks.Seen(interface: "en5", range: "10.43.0.0/24", mark: "c")
        XCTAssertEqual(LocalNetworks.here(choice, [home, wider]), [])
        XCTAssertEqual(LocalNetworks.here(choice, [.init(interface: "en5", range: "10.42.0.0/16", mark: "a")]), [], "Not the chosen range itself")
        XCTAssertEqual(LocalNetworks.here(choice, [home, apart]), [range])
        XCTAssertEqual(LocalNetworks.switches(choice, compiled: [range], open: [range], previous: [home], now: [home, wider]), [])
        XCTAssertEqual(LocalNetworks.switches(choice, compiled: [range], open: [], previous: [home], now: [home, apart]), [range])
        XCTAssertNil(LocalNetworks.select([range: .wifi], keeping: [], seen: [home, wider]))
        XCTAssertEqual(LocalNetworks.select([range: .wifi], keeping: [], seen: [.init(interface: "en5", range: range, mark: "a"), home])?.first?.mark, "a,b")
        XCTAssertNil(LocalNetworks.select([range: .wifi], keeping: [], seen: [home, cafe]))
        XCTAssertEqual(LocalNetworks.rows(choice, [cafe]).map(\.chosen), [false, true])
        XCTAssertEqual(LocalNetworks.switches(choice, compiled: [range], open: [], previous: [], now: [home]), [])
        XCTAssertEqual(LocalNetworks.switches(choice, compiled: [range], open: [], previous: [home], now: [home]), [range])
        XCTAssertEqual(LocalNetworks.switches(choice, compiled: [range], open: [range], previous: [home], now: [cafe]), [])
        XCTAssertEqual(LocalNetworks.switches(choice, compiled: [range], open: [], previous: [cafe], now: [cafe]), [])
        XCTAssertEqual(LocalNetworks.switches(choice, compiled: [], open: [], previous: [home], now: [home]), [])
        // After a change two more readings always follow, also with everything in place: the router of the network just left may still be known.
        XCTAssertEqual((1...3).map { LocalNetworks.again(after: $0, waiting: false, missing: false) }, [1, 2, nil])
        XCTAssertEqual((1...9).map { LocalNetworks.again(after: $0, waiting: false, missing: true) }, [1, 2, 3, 3, 10, 15, 15, 30, nil])
        XCTAssertEqual([1, 5, 10].map { LocalNetworks.again(after: $0, waiting: true, missing: false) }, [1, 1, nil])
    }

    func testNetworkOffBeatsAnEarlierOnAndLateReadings() throws {
        let old = try JSONDecoder().decode(Taildrop.Record.self, from: Data(#"{"node":"old"}"#.utf8))
        XCTAssertNil(old.networks)
        let choices = Disk().choices { "networks-\($0)" }
        let selection = LocalNetworks.Selection(salt: "test", chosen: [.init(range: "10.42.0.0/24", mark: "a", kind: .wifi)])
        XCTAssertTrue(choices.turnOn(uid, at: 1) { $0.networks = selection; return true })
        XCTAssertTrue(choices.noting(uid, identity: "node"))
        XCTAssertFalse(choices.turnOn(uid, at: 2) { $0.networks = nil; return false })
        XCTAssertEqual(choices.state(uid), .on(.init(node: "node", networks: selection)))
        let gate = Taildrop.Gate { _ in }
        let stale = gate.ticket(), pending = gate.renew()
        XCTAssertFalse(gate.open(stale))
        gate.close()
        XCTAssertFalse(gate.open(pending))
        let late = gate.ticket()
        XCTAssertEqual(choices.off(uid, at: 4, close: { gate.close() }, delete: {}), true)
        XCTAssertFalse(choices.turnOn(uid, at: 3) { $0.networks = selection; return true })
        XCTAssertFalse(gate.open(late))
        XCTAssertEqual(choices.state(uid), .off)
    }

    // MARK: Offering this Mac as an exit node

    /// The exit node choice is a record of its own, beside the files one, with the same rules of order.
    func testTheExitNodeChoiceIsAnotherRecordBesideTheFilesOne() {
        let disk = Disk()
        let files = disk.choices()
        let exits = disk.choices(name: { "exitnode-\($0)" })
        XCTAssertEqual(exits.state(uid), .off)
        XCTAssertTrue(files.turnOn(uid, at: 1))
        XCTAssertFalse(exits.isOn(uid), "The files choice is not this one's")
        XCTAssertTrue(exits.turnOn(uid, at: 2))
        XCTAssertTrue(files.isOn(uid), "And this one is not the files choice's")
        XCTAssertEqual(Set(disk.files.keys), ["exitnode-501", "files-501"])
        XCTAssertEqual(exits.off(uid, at: 3, close: {}, delete: {}), true)
        XCTAssertFalse(exits.isOn(uid))
        XCTAssertTrue(files.isOn(uid), "Its Off takes nothing of the files choice")
        XCTAssertFalse(exits.turnOn(uid, at: 3), "A later Off always wins")
    }

    /// The engine offers this Mac only with Reach your tailnet on and no exit node in use; nothing else changes.
    func testThisMacIsOfferedAsAnExitNodeOnlyWithReachAndNoExitInUse() throws {
        for (reach, exit, defaultExit) in [(false, false, false), (false, true, false), (true, true, true)] {
            XCTAssertEqual(try compile(input(reach: reach, exit: exit, defaultExit: defaultExit, files: false, offer: true)),
                           try compile(input(reach: reach, exit: exit, defaultExit: defaultExit, files: false, offer: false)), "reach \(reach) exit \(exit)")
        }
        let on = try compile(input(reach: true, files: false, offer: true))
        var ts = try XCTUnwrap(endpoint(on))
        XCTAssertEqual(ts["advertise_exit_node"] as? Bool, true)
        ts["advertise_exit_node"] = nil
        XCTAssertEqual(ts as NSDictionary, try XCTUnwrap(endpoint(try compile(input(reach: true, files: false, offer: false)))) as NSDictionary,
                       "Nothing else changes")
        XCTAssertTrue(ConfigVet.advertisesExitNode(on))
        XCTAssertNoThrow(try ConfigVet.check(on))
    }

    /// A sealed copy made while the choice was on offers nothing once it is off: what is left is exactly the
    /// configuration without the option.
    func testAStaleCopyOffersNothingOnceTheChoiceIsOff() throws {
        let on = try compile(input(reach: true, files: false, offer: true))
        XCTAssertEqual(try ConfigVet.exitNode(on, allowed: true), on)
        let stripped = try ConfigVet.exitNode(on, allowed: false)
        XCTAssertEqual(stripped, try compile(input(reach: true, files: false, offer: false)))
        XCTAssertFalse(ConfigVet.advertisesExitNode(stripped))
        XCTAssertNoThrow(try ConfigVet.check(stripped))
        XCTAssertFalse(try ConfigVet.exitNode(stripped, allowed: false).contains("advertise_exit_node"))
    }

    /// Sharing a web page never started: its account was read from what runs, whose folder names the user.
    func testServeReadsItsAccountFromTheCheckedConfiguration() throws {
        for account in [nil, "a1b2c3d4"] {
            var s = Setup(routes: [], defaultRoute: DIRECT)
            s.home.tailscale = true
            s.home.tsAccount = account
            let checked = try Compiler.compile(.init(setup: s, links: [:], apps: [:], selfPattern: ""))
            XCTAssertEqual(TailnetServe.account(checked), account ?? "")
            XCTAssertNil(TailnetServe.account(try ConfigVet.owned(checked, by: 501)), "what runs can't say it")
        }
        XCTAssertNil(TailnetServe.account(try Compiler.compile(.init(setup: Setup(routes: [], defaultRoute: DIRECT), links: [:], apps: [:], selfPattern: ""))))
    }
}
