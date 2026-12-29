import XCTest

final class FileSendTests: XCTestCase {
    private func board(watching: String? = nil) -> (FileSend.Board, Int) {
        var board = FileSend.Board()
        if let watching { board.watch(watching) }
        let n = board.begin(peer: "n1", device: "studio-pc", first: "holiday.zip", count: 1)!
        return (board, n)
    }

    private func state(_ sent: Int64, _ end: Taildrop.SendEnd? = nil) -> Taildrop.SendState { .init(sent: sent, total: 100, end: end) }

    func testWords() {
        var (b, n) = board()
        XCTAssertNil(b.update(n, state(34), seen: true))
        XCTAssertEqual(b.running?.progress, "Sending holiday.zip · 34%")
        XCTAssertEqual(b.running?.line, "Sending holiday.zip to studio-pc")
        XCTAssertEqual(b.running?.spoken, "Sending to studio-pc, 34 percent")
        var send = FileSend.Send(peer: "n1", device: "pixel", first: "a", count: 3)
        XCTAssertNil(send.percent)
        XCTAssertEqual(send.progress, "Sending a and 2 more")
        let ends: [Taildrop.SendEnd: FileSend.Words] = [
            .sent: .init(title: "Sent a and 2 more to pixel"), .cancelled: .init(title: "Sending cancelled"),
            .stopped: .init(title: "Sending stopped", detail: "Part or all of it may already have reached the other device."),
            .failed: .init(title: "Couldn't send the files", detail: "Check that the other device is on and accepts files."),
        ]
        for (end, words) in ends {
            send.state.end = end
            XCTAssertEqual(send.ending, words)
        }
    }

    func testOneSendAtATimeAndAnEarlierAnswerChangesNothing() {
        var (b, n) = board()
        XCTAssertNil(b.begin(peer: "n2", device: "pixel", first: "x", count: 1))
        XCTAssertEqual(b.update(n, state(100, .sent), seen: true)?.title, "Sent holiday.zip to studio-pc")
        let next = b.begin(peer: "n2", device: "pixel", first: "x", count: 1)!
        XCTAssertNil(b.update(n, state(5, .failed), seen: true))
        XCTAssertNil(b.lost(n, started: true, seen: true))
        XCTAssertEqual(b.running?.peer, "n2")
        XCTAssertEqual(b.number, next)
    }

    func testAnEndTheSheetShowsIsNoNoticeAndGoesWithTheSheet() {
        var (b, n) = board(watching: "n1")
        XCTAssertNil(b.update(n, state(100, .sent), seen: true))
        XCTAssertEqual(b.send?.ending?.title, "Sent holiday.zip to studio-pc")
        b.unwatch("n2")
        XCTAssertNotNil(b.send)
        b.unwatch("n1")
        XCTAssertNil(b.send)
    }

    func testAnEndNobodySeesIsANotice() {
        // The sheet is open but unbraid is behind other windows: told both ways.
        var (b, n) = board(watching: "n1")
        XCTAssertNotNil(b.update(n, state(100, .sent), seen: false))
        XCTAssertNotNil(b.send)
        // Another device's sheet: a notice, and nothing kept.
        (b, n) = board(watching: "n2")
        XCTAssertNotNil(b.update(n, state(1, .stopped), seen: true))
        XCTAssertNil(b.send)
    }

    func testARunningSendOutlivesItsSheet() {
        var (b, _) = board(watching: "n1")
        b.unwatch("n1")
        XCTAssertNotNil(b.running)
    }

    func testALostConnection() {
        for (started, end) in [(true, Taildrop.SendEnd.stopped), (false, .failed)] {
            var (b, n) = board(watching: "n1")
            XCTAssertNil(b.lost(n, started: started, seen: true))
            XCTAssertEqual(b.send?.state.end, end)
        }
    }

    func testARefusalIsSaidOnItsDevice() {
        var (b, n) = board(watching: "n1")
        XCTAssertNil(b.refused(n, FileSend.Problem.folder.words, seen: true))
        XCTAssertNil(b.send)
        XCTAssertEqual(b.problem?.words.title, "Folders can't be sent")
        XCTAssertEqual(sheet(b, "n1").problem?.title, "Folders can't be sent")
        XCTAssertNil(sheet(b, "n2").problem)
        b.unwatch("n1")
        XCTAssertNil(b.problem)
    }

    private func sheet(_ b: FileSend.Board, _ peer: String, canSend: Bool = true) -> FileSend.Sheet {
        FileSend.Sheet(board: b, peer: peer, canSend: canSend, choose: {}, cancel: {})
    }

    func testTheSheetOfAnotherDeviceSaysWhoIsBusy() {
        let (b, _) = board()
        XCTAssertTrue(sheet(b, "n1").sending)
        XCTAssertNil(sheet(b, "n1").busy)
        XCTAssertEqual(sheet(b, "n2").busy, "Already sending to studio-pc. Wait for it to finish, or cancel it.")
        XCTAssertNil(sheet(b, "n2", canSend: false).busy)
    }

    func testSendFilesIsOfferedOnlyToADeviceThatCanTakeThemNow() {
        func can(choice: Bool = true, connected: Bool = true, thisMac: Bool = false, online: Bool = true, receives: Bool? = true) -> Bool {
            FileSend.canSend(choice: choice, connected: connected, thisMac: thisMac, online: online, receives: receives)
        }
        XCTAssertTrue(can())
        XCTAssertFalse(can(choice: false))
        XCTAssertFalse(can(connected: false))
        XCTAssertFalse(can(thisMac: true))
        XCTAssertFalse(can(online: false))
        XCTAssertFalse(can(receives: false))
        XCTAssertFalse(can(receives: nil))
    }

    func testTheSwitch() {
        func row(reach: Bool = true, exit: Bool = false, choice: Bool = false, saving: Bool? = nil, failed: Bool = false,
                 shareOff: Bool = false) -> FileSend.Switch {
            .row(reach: reach, exitNode: exit, choice: choice, saving: saving, failed: failed, shareOff: shareOff)
        }
        XCTAssertEqual(row(), .init(enabled: true, caption: "Send and receive files with your other devices"))
        XCTAssertEqual(row(choice: true), .init(on: true, enabled: true, caption: "On · files other devices send arrive in Downloads"))
        XCTAssertEqual(row(choice: true, shareOff: true).caption,
                       "On · Send Files is off for this device. Turn on Send Files in your Tailscale admin console.")
        XCTAssertEqual(row(reach: false, choice: true), .init(caption: "Off while Reach your tailnet is off."))
        XCTAssertEqual(row(reach: false, exit: true).caption,
                       "Off while Reach your tailnet is off. An exit node alone does not turn this on.")
        XCTAssertEqual(row(failed: true), .init(enabled: true, caption: "Couldn't save this choice. Try again.", tryAgain: true))
        XCTAssertEqual(row(saving: true).enabled, false)
        XCTAssertTrue(row(saving: true).on)
        XCTAssertFalse(row(saving: false).on)
    }

    func testOnlyPlainFilesAreOpened() throws {
        let folder = FileManager.default.temporaryDirectory.appending(path: "choose-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appending(path: "a.txt"), pipe = folder.appending(path: "pipe")
        try Data("hello".utf8).write(to: file)
        XCTAssertEqual(mkfifo(pipe.path, 0o600), 0)
        let opened = try FileSend.open([file]).get()
        XCTAssertEqual(opened.map(\.name), ["a.txt"])
        XCTAssertEqual(opened.map(\.size), [5])
        XCTAssertTrue(Taildrop.plain(opened[0]))
        XCTAssertEqual(fcntl(opened[0].handle.fileDescriptor, F_GETFL) & O_ACCMODE, O_RDONLY)
        for (urls, why) in [([file, folder], FileSend.Problem.folder), ([pipe], .unreadable), ([folder.appending(path: "gone")], .unreadable),
                            ([URL(string: "https://example.org/a")!], .unreadable), ([], .unreadable),
                            (Array(repeating: file, count: Taildrop.sendLimit + 1), .tooMany)] {
            guard case .failure(let problem) = FileSend.open(urls) else { XCTFail("\(why)"); continue }
            XCTAssertEqual(problem, why)
        }
    }

    func testShareNoteMatchesExactlyAndCanOnlyBeTakenOnce() throws {
        let one = URL(fileURLWithPath: "/files/first.unbraidbackup")
        let two = URL(fileURLWithPath: "/files/second.txt")
        let now = Date(timeIntervalSince1970: 1_000)
        let written = try XCTUnwrap(ShareNote(urls: [one, two], at: now))
        var note: ShareNote? = written
        XCTAssertFalse(ShareNote.take(&note, for: [one], at: now))
        XCTAssertFalse(ShareNote.take(&note, for: [one, one], at: now))
        XCTAssertFalse(ShareNote.take(&note, for: [one, two, two], at: now))
        XCTAssertFalse(ShareNote.take(&note, for: [one, URL(string: "https://example.org/second.txt")!], at: now))
        XCTAssertFalse(ShareNote.take(&note, for: [two, one], at: now.addingTimeInterval(-1)))
        XCTAssertTrue(ShareNote.take(&note, for: [two, one], at: now.addingTimeInterval(29)))
        XCTAssertFalse(ShareNote.take(&note, for: [one, two], at: now.addingTimeInterval(29)))
        note = written
        XCTAssertFalse(ShareNote.take(&note, for: [one, two], at: now.addingTimeInterval(30)))
        XCTAssertNil(ShareNote(urls: [], at: now))
        XCTAssertNil(ShareNote(urls: Array(repeating: one, count: 101), at: now))
        XCTAssertEqual(ShareNote.limit, Taildrop.sendLimit)
    }

    func testShareSizeLineAndFullFirstName() {
        let single = FileSend.Selection(first: "A long filename.pdf", sizes: [12])
        XCTAssertEqual(single.title, "A long filename.pdf")
        XCTAssertEqual(single.line, "1 file · 12 B")
        let multiple = FileSend.Selection(first: "Holiday.pdf", sizes: [12_000_000, 17_000_000, 19_000_000])
        XCTAssertEqual(multiple.title, "Holiday.pdf and 2 more")
        XCTAssertEqual(multiple.line, "3 files · 48 MB")
        XCTAssertEqual(FileSend.Selection(first: "Empty", sizes: [0]).line, "1 file · 0 B")
    }

    func testShareConsumesOnlyTheMatchingNoteOnDisk() throws {
        let directory = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let first = [directory.appending(path: "backup.unbraidbackup")]
        let second = [directory.appending(path: "file.zip")]
        let now = Date(timeIntervalSince1970: 1_000)
        let old = try XCTUnwrap(ShareNote(urls: second, at: now.addingTimeInterval(-30))).write(in: directory)
        let current = try XCTUnwrap(ShareNote(urls: first, at: now)).write(in: directory)
        let next = try XCTUnwrap(ShareNote(urls: second, at: now.addingTimeInterval(1))).write(in: directory)
        XCTAssertFalse(FileManager.default.fileExists(atPath: old.path))
        XCTAssertFalse(ShareNote.consume(second, in: directory, at: now))
        XCTAssertTrue(ShareNote.consume(first, in: directory, at: now))
        XCTAssertFalse(ShareNote.consume(first, in: directory, at: now))
        XCTAssertFalse(FileManager.default.fileExists(atPath: current.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: next.path))
        XCTAssertTrue(ShareNote.consume(second, in: directory, at: now.addingTimeInterval(1)))
    }

    func testShareWindowFollowsTheConnectionAndSend() {
        func state(_ phase: Snapshot.Phase = .on, status: TailscaleStatus? = .connected, enrolled: Bool = true, routed: Bool = true,
                   choice: Bool = true, canShare: Bool? = true, running: String? = nil, session: TailnetDevices.Session? = nil)
            -> FileSend.ShareState {
            let access = TailnetDevices.Access(signedIn: true, setupKnown: true, erasing: false, configured: true,
                                                enrolled: enrolled, routed: routed, phase: phase, status: status)
            return .init(access: access, session: session, choice: choice, canShare: canShare, running: running)
        }
        XCTAssertEqual(state(.off).message, "Turn on unbraid to send files.")
        XCTAssertEqual(state(.off).action, .openMain)
        XCTAssertEqual(state(.connecting).message, state(.off).message)
        XCTAssertEqual(state(.paused).message, "Resume unbraid to send files.")
        XCTAssertEqual(state(status: .signInNeeded).message, "Sign in to Tailscale to send files.")
        XCTAssertEqual(state(status: .signInNeeded).action, .openTailscale)
        XCTAssertEqual(state(status: nil, enrolled: false).message, state(status: .signInNeeded).message)
        XCTAssertEqual(state(choice: false).message, "Turn on Send and receive files to send files.")
        XCTAssertEqual(state(choice: false).action, .openTailscale)
        XCTAssertEqual(state(routed: false).message, "Turn on Reach your tailnet to send files.")
        XCTAssertEqual(state(routed: false).action, .openTailscale)
        XCTAssertEqual(state().message, "Getting your devices…")
        XCTAssertEqual(state(running: "phone").message, "Sending files to phone. Wait until it's done.")

        func device(_ name: String, online: Bool = true, receives: Bool? = true) -> TailnetDevices.Device {
            .init(id: name, name: name, os: "", online: online, lastSeen: 0, exitOption: false, canReceiveFiles: receives)
        }
        let me = device("this Mac")
        let peers = [device("A offline", online: false), device("B unavailable", receives: nil), device("C phone")]
        let session = TailnetDevices.Session(epoch: 1, devices: .init(me: me, owners: [.init(label: nil, devices: peers + [me])]))
        let ready = state(session: session)
        XCTAssertNil(ready.message)
        XCTAssertEqual(ready.devices.map(\.device.name), ["C phone", "A offline", "B unavailable"])
        XCTAssertEqual(ready.devices.map(\.status), ["Online", "Offline", "Doesn't accept files"])
        XCTAssertEqual(ready.devices.map(\.selectable), [true, false, false])
        XCTAssertEqual(state(canShare: false, session: session).message,
                       "Send Files is off for this device. Turn on Send Files in your Tailscale admin console.")
        let away = TailnetDevices.Session(epoch: 1, devices: .init(me: me, owners: [.init(label: nil, devices: [peers[0], me])]))
        XCTAssertEqual(state(session: away).message, "None of your devices can receive files right now.")
        XCTAssertTrue(state(running: "phone", session: session).devices.isEmpty)
    }
    /// Finder's Share menu left unbraid out on macOS 27 with a rule of our own that counted attachments across items,
    /// though NSPredicate accepted it. Only the system's own key, with the limit the send has.
    func testFinderOffersUnbraidForAsManyFilesAsASendTakes() throws {
        let file = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().appending(path: "Share/Info.plist")
        let info = try XCTUnwrap(PropertyListSerialization.propertyList(from: Data(contentsOf: file), format: nil) as? [String: Any])
        let attributes = try XCTUnwrap((info["NSExtension"] as? [String: Any])?["NSExtensionAttributes"] as? [String: Any])
        let rule = try XCTUnwrap(attributes["NSExtensionActivationRule"] as? [String: Int])
        XCTAssertEqual(rule, ["NSExtensionActivationSupportsFileWithMaxCount": Taildrop.sendLimit])
    }

    /// macOS lets the sandboxed Share extension open a file only in an app that claims its type (-10820 otherwise).
    func testTheAppTakesEveryFileFromTheShareExtensionWithoutOfferingItself() throws {
        let file = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().appending(path: "App/Info.plist")
        let info = try XCTUnwrap(NSDictionary(contentsOf: file) as? [String: Any])
        let kinds = try XCTUnwrap(info["CFBundleDocumentTypes"] as? [[String: Any]])
        let any = try XCTUnwrap(kinds.first { $0["LSItemContentTypes"] as? [String] == ["public.data"] })
        XCTAssertEqual(any["CFBundleTypeRole"] as? String, "Viewer")
        XCTAssertEqual(any["LSHandlerRank"] as? String, "None")
    }
}
