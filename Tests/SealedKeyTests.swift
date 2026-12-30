import CryptoKit
import Security
import XCTest

/// Where the app's sealing key comes from, in release and in development builds.
final class SealedKeyTests: XCTestCase {
    func testSharingFollowsOnlySuccessfulStopsForOneUser() throws {
        let dir = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let key = SymmetricKey(size: .bits256), vault = Sealed(dir: dir, key: { key })
        let other = "abcd1234"
        var stops = 0
        func select(_ id: String) -> Bool { vault.prepareSharing(501, account: id) { stops += 1 } }
        XCTAssertTrue(select(""))
        XCTAssertFalse(vault.prepareSharing(501, account: other) { throw Fail("fixture") })
        XCTAssertNil(try vault.open("sharing-501"))
        XCTAssertTrue(select(other))
        XCTAssertTrue(select(other))
        XCTAssertEqual(stops, 1)
        XCTAssertTrue(vault.prepareSharing(502, account: "") { XCTFail() })
        try vault.removeSharing(501, account: "") { XCTFail() }
        XCTAssertTrue(select(other))
        XCTAssertEqual(stops, 1)
        try vault.removeSharing(501, account: other) {}
        XCTAssertNil(try vault.open("sharing-501"))
        XCTAssertTrue(select(other))
        XCTAssertTrue(select(""))
        XCTAssertEqual(stops, 3)
        try vault.removeSharing(501, account: nil) {}
        XCTAssertNil(try vault.open("sharing-501"))
        XCTAssertFalse(Sealed(dir: dir, key: { nil }).prepareSharing(501, account: other) {})
    }

    func testADamagedSharingRecordNeverHoldsUpAnErase() throws {
        let dir = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let key = SymmetricKey(size: .bits256), vault = Sealed(dir: dir, key: { key })
        XCTAssertTrue(vault.prepareSharing(501, account: "abcd1234") {})
        try Data("damaged".utf8).write(to: dir.appending(path: "sharing-501"))
        var stops = 0
        try vault.removeSharing(501, account: "") { stops += 1 }
        XCTAssertEqual(stops, 1)
        XCTAssertNil(try vault.open("sharing-501"))
    }

    func testAnErasedIdentityGetsNewCallbacksOnlyWithTheNextTailscale() {
        XCTAssertFalse(TailscaleIdentity.needsNewCallbacks(current: "", retired: true, next: nil), "nothing reads the state")
        XCTAssertTrue(TailscaleIdentity.needsNewCallbacks(current: "", retired: true, next: ""), "the same account signs in again")
        XCTAssertFalse(TailscaleIdentity.needsNewCallbacks(current: "", retired: false, next: ""))
        XCTAssertFalse(TailscaleIdentity.needsNewCallbacks(current: "a1", retired: false, next: nil))
        XCTAssertTrue(TailscaleIdentity.needsNewCallbacks(current: "a1", retired: false, next: "a2"))
        XCTAssertTrue(TailscaleIdentity.needsNewCallbacks(current: nil, retired: false, next: nil))
    }

    func testLateStateWriteOnlyReachesItsOwnAccount() throws {
        let dir = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let key = SymmetricKey(size: .bits256), vault = Sealed(dir: dir, key: { key })
        let old = TailscaleIdentity.Record(owner: 501, account: "")
        let new = TailscaleIdentity.Record(owner: 501, account: "abcd1234")
        XCTAssertTrue(old.write(Data([1]), in: vault))
        XCTAssertNil(try new.read(vault))
        XCTAssertTrue(new.write(Data([2]), in: vault))
        XCTAssertTrue(old.write(Data([3]), in: vault))
        XCTAssertEqual(try new.read(vault), Data([2]))
        XCTAssertTrue(new.write(nil, in: vault))
        XCTAssertEqual(try old.read(vault), Data([3]))
    }

    func testRemovingOneOrAllAccountsNeverCrossesUsers() throws {
        let dir = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let key = SymmetricKey(size: .bits256), vault = Sealed(dir: dir, key: { key })
        let names = ["tailscale-501", "tailscale-501-abcd1234", "tailscale-501-abcd1235", "tailscale-5010", "tailscale-5010-abcd1234"]
        for name in names { XCTAssertTrue(vault.write(name, Data(name.utf8))) }
        for account in ["abcd1234", nil] {
            for name in names where ConfigVet.matchesState(name, uid: 501, account: account) { XCTAssertTrue(vault.write(name, nil)) }
            for (i, name) in names.enumerated() {
                let kept = i >= 3 || (account != nil && i != 1)
                XCTAssertEqual(try vault.open(name), kept ? Data(name.utf8) : nil)
            }
        }
    }

    /// An Off with nothing saved is done, also asked twice (an app that quit before it heard the answer asks again): on
    /// real files, where removing one that isn't there is an error.
    func testAnOffWithNothingSavedIsDone() {
        let dir = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let key = SymmetricKey(size: .bits256), vault = Sealed(dir: dir, key: { key })
        let choices = Taildrop.Choices(read: { try vault.open($0) }, write: { vault.write($0, $1) })
        XCTAssertEqual(choices.off(501, at: 1, close: {}, delete: {}), true, "Never on")
        XCTAssertTrue(choices.turnOn(501, at: 2))
        XCTAssertEqual(choices.off(501, at: 3, close: {}, delete: {}), true)
        XCTAssertEqual(choices.off(501, at: 4, close: {}, delete: {}), true, "Asked again")
        XCTAssertFalse(choices.isOn(501))
    }

    private let planted = SymmetricKey(size: .bits256)
    private let own = SymmetricKey(size: .bits256)

    private func key(_ c: Sealed.Choice) -> SymmetricKey? {
        switch c {
        case .use(let k), .adopt(let k): k
        default: nil
        }
    }

    func testAReleaseNeverAdoptsAKeyFromTheFileBasedKeychain() {
        // Any process running as the user can put one there: a release creates its own instead, without even looking.
        var looked = false
        let c = Sealed.choose(modern: .missing, legacy: { looked = true; return .found(planted) }(), developmentKeys: false)
        guard case .create = c else { return XCTFail("\(c)") }
        XCTAssertFalse(looked)
    }

    func testAReleaseWithoutItsAppGroupHasNoKey() {
        var looked = false
        let c = Sealed.choose(modern: .failed(errSecMissingEntitlement), legacy: { looked = true; return .found(planted) }(), developmentKeys: false)
        guard case .none = c else { return XCTFail("\(c)") }
        XCTAssertFalse(looked)
    }

    func testTheDataProtectionKeyIsUsedWhenThere() {
        for dev in [false, true] {
            XCTAssertEqual(key(Sealed.choose(modern: .found(own), legacy: .found(planted), developmentKeys: dev)).map(raw), raw(own))
        }
    }

    func testAnUnreadableKeyIsNeverReplaced() {
        for dev in [false, true] {
            guard case .none = Sealed.choose(modern: .failed(errSecInteractionNotAllowed), legacy: .missing, developmentKeys: dev) else { return XCTFail() }
        }
        guard case .none = Sealed.choose(modern: .missing, legacy: .failed(errSecInteractionNotAllowed), developmentKeys: true) else { return XCTFail() }
    }

    func testDevelopmentBuildsKeepTheirOldKeyAndTestRunsTheFileBasedKeychain() {
        guard case .adopt(let k) = Sealed.choose(modern: .missing, legacy: .found(own), developmentKeys: true) else { return XCTFail() }
        XCTAssertEqual(raw(k), raw(own))
        guard case .create = Sealed.choose(modern: .missing, legacy: .missing, developmentKeys: true) else { return XCTFail() }
        // The unsigned test runs have no app group: the file-based keychain.
        guard case .fileBased = Sealed.choose(modern: .failed(errSecMissingEntitlement), legacy: .missing, developmentKeys: true) else { return XCTFail() }
    }

    private func raw(_ k: SymmetricKey) -> Data { k.withUnsafeBytes { Data($0) } }
}

/// Telling "no file" apart from "can't open it now": only the first may count as no state.
final class SealedOpenTests: XCTestCase {
    private var dir: URL!

    override func setUp() { dir = FileManager.default.temporaryDirectory.appending(path: "sealed-\(UUID().uuidString)") }
    override func tearDown() { try? FileManager.default.removeItem(at: dir) }

    func testSweepKeepsRecentAndUnrelatedFiles() throws {
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let now = Date(), old = ".config.\(UUID().uuidString).tmp"
        let fresh = ".tailscale-501.\(UUID().uuidString).tmp", unrelated = ".config.not-a-uuid.tmp"
        for name in [old, fresh, unrelated] {
            try Data("sealed".utf8).write(to: dir.appending(path: name))
        }
        try FileManager.default.setAttributes([.modificationDate: now.addingTimeInterval(-61)], ofItemAtPath: dir.appending(path: old).path)
        XCTAssertTrue(Sealed.sweepTemps(dir, now: now))
        XCTAssertFalse(FileManager.default.fileExists(atPath: dir.appending(path: old).path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: dir.appending(path: fresh).path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: dir.appending(path: unrelated).path))
    }

    func testOnlyAMissingFileIsNoState() throws {
        let key = SymmetricKey(size: .bits256)
        let vault = Sealed(dir: dir, key: { key })
        XCTAssertNil(try vault.open("tailscale"))
        XCTAssertTrue(vault.write("tailscale", Data("{}".utf8)))
        XCTAssertEqual(try vault.open("tailscale"), Data("{}".utf8))
        // Damaged, or sealed under another key: an error, never "nothing there".
        try Data("not sealed".utf8).write(to: dir.appending(path: "tailscale"))
        XCTAssertThrowsError(try vault.open("tailscale"))
        XCTAssertNil(vault.read("tailscale"))
        let otherKey = SymmetricKey(size: .bits256)
        let other = Sealed(dir: dir, key: { otherKey })
        XCTAssertTrue(other.write("tailscale", Data("{}".utf8)))
        XCTAssertThrowsError(try vault.open("tailscale"))
        // A file that is there but can't be read now is not "no state" either.
        try FileManager.default.setAttributes([.posixPermissions: 0], ofItemAtPath: dir.appending(path: "tailscale").path)
        XCTAssertThrowsError(try vault.open("tailscale"))
        XCTAssertNil(try Sealed(dir: dir.appending(path: "gone"), key: { key }).open("x"))
    }
}
