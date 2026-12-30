import CryptoKit
import Foundation
import Synchronization
import XCTest

@MainActor
final class ProfileRenameCrashTests: XCTestCase {
    private let dir = URL.temporaryDirectory.appending(path: "profile-crash-\(UUID().uuidString)")
    private let suite = "profile-crash-\(UUID().uuidString)"
    private let key = SymmetricKey(size: .bits256)
    private let writeFault = WriteFault()

    private nonisolated final class WriteFault: Sendable {
        let filename = Mutex<String?>(nil)
    }

    override func tearDown() async throws {
        await FileWork.shared.drain()
        try? FileManager.default.removeItem(at: dir)
        UserDefaults(suiteName: suite)?.removePersistentDomain(forName: suite)
    }

    func testRenameKeepsBothNamesUntilSetupWriteIsConfirmed() async throws {
        let vault = vault()
        try seedSetup("Before", in: vault)
        try seedAccounts([account(used: "Before")], in: vault)
        let s = store(vault)
        // Reintroduce a leftover destination after launch, as if a previous account cleanup could not write.
        XCTAssertTrue(s.saveTsAccounts(.init(entries: [account(used: "Before"), account(id: "bbbb1234", used: "After")])))

        writeFault.filename.withLock { $0 = "tailscale.bin" }
        XCTAssertFalse(s.editProfile("Before", to: "After"))
        XCTAssertEqual(s.setup.profile, "Before")
        XCTAssertFalse(s.unsaved)

        writeFault.filename.withLock { $0 = "setup.bin" }
        XCTAssertTrue(s.editProfile("Before", to: "After"))
        let failed = await confirm(s)
        XCTAssertFalse(failed)
        XCTAssertTrue(s.unsaved)
        XCTAssertEqual(s.setup.profile, "After")
        let before = try savedSetup(in: vault)
        XCTAssertEqual(before.profile, "Before")
        let staged = try savedAccounts(in: vault).entries
        let source = try XCTUnwrap(staged.first { $0.id == "abcd1234" })
        let stale = try XCTUnwrap(staged.first { $0.id == "bbbb1234" })
        XCTAssertEqual(source.use(in: before)?.apps, ["example.app": "exit"])
        XCTAssertEqual(source.profiles["Before"]?.apps, ["example.app": "exit"])
        XCTAssertEqual(source.profiles["After"]?.apps, ["example.app": "exit"])
        XCTAssertNil(stale.profiles["After"])
        XCTAssertNil(stale.use)

        writeFault.filename.withLock { $0 = nil }
        let retried = await confirm(s)
        XCTAssertTrue(retried)
        XCTAssertFalse(s.unsaved)
        let after = try savedSetup(in: vault)
        XCTAssertEqual(after.profile, "After")
        let parked = try XCTUnwrap(savedAccounts(in: vault).entries.first)
        XCTAssertNil(parked.profiles["Before"])
        XCTAssertNotEqual(parked.used, "Before")
        XCTAssertEqual(parked.use(in: after)?.apps, ["example.app": "exit"])
    }

    func testDeleteKeepsParkedChoicesUntilSetupWriteIsConfirmed() async throws {
        let vault = vault()
        try seedSetup("Before", in: vault)
        try seedAccounts([account(used: "Before")], in: vault)
        let s = store(vault)
        let originalAccounts = try vault.open("tailscale.bin")

        writeFault.filename.withLock { $0 = "setup.bin" }
        XCTAssertTrue(s.editProfile("Before", to: nil))
        let failed = await confirm(s)
        XCTAssertFalse(failed)
        XCTAssertTrue(s.unsaved)
        XCTAssertEqual(try savedSetup(in: vault).profile, "Before")
        XCTAssertEqual(try vault.open("tailscale.bin"), originalAccounts)

        writeFault.filename.withLock { $0 = nil }
        let retried = await confirm(s)
        XCTAssertTrue(retried)
        XCTAssertTrue(try savedSetup(in: vault).profiles.isEmpty)
        let parked = try XCTUnwrap(savedAccounts(in: vault).entries.first)
        XCTAssertNil(parked.profiles["Before"])
        XCTAssertNil(parked.used)
        XCTAssertNil(parked.use)
        s.update { $0.saveAs("Before") }
        let reused = await confirm(s)
        XCTAssertTrue(reused)
        XCTAssertEqual(try savedSetup(in: vault).profile, "Before")
        XCTAssertNil(s.tsAccounts.entries.first?.use(in: s.setup))
    }

    /// The first rename's cleanup must not take the choices of the name the second one brought back.
    func testRenamingThereAndBackKeepsTheChoices() async throws {
        let vault = vault()
        try seedSetup("Before", in: vault)
        try seedAccounts([account(used: "Before")], in: vault)
        let s = store(vault)
        XCTAssertTrue(s.editProfile("Before", to: "After"))
        XCTAssertTrue(s.editProfile("After", to: "Before"))
        let saved = await confirm(s)
        XCTAssertTrue(saved)
        let parked = try XCTUnwrap(savedAccounts(in: vault).entries.first)
        XCTAssertEqual(parked.use(in: try savedSetup(in: vault))?.apps, ["example.app": "exit"])
        XCTAssertNil(parked.profiles["After"])
    }

    private func store(_ vault: Sealed) -> Store {
        Store(dir: dir, vault: vault, defaults: UserDefaults(suiteName: suite)!)
    }

    private func vault() -> Sealed {
        Sealed(dir: dir, beforeRename: { [dir, writeFault] name in
            guard writeFault.filename.withLock({ $0 }) == name else { return }
            // Fail the atomic replacement while leaving the old file available to inspect.
            for url in (try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)) ?? []
            where url.lastPathComponent.hasPrefix(".\(name).") && url.pathExtension == "tmp" {
                try? FileManager.default.removeItem(at: url)
            }
        }, key: { [key] in key })
    }

    private func account(id: String = "abcd1234", used name: String) -> TsAccount {
        let profile = Profile(name: name, defaultRoute: DIRECT, apps: ["example.app": "exit"])
        let choices = TsAccount.Use(profile, exits: ["exit"], fallback: DIRECT)
        return TsAccount(id: id, use: choices, used: name, profiles: [name: choices])
    }

    private func seedSetup(_ name: String?, in vault: Sealed) throws {
        let profiles = name.map { [Profile(name: $0, defaultRoute: DIRECT)] } ?? []
        var setup = Setup(routes: [], defaultRoute: DIRECT, profiles: profiles, profile: name)
        setup.profileSalt = UUID().uuidString
        XCTAssertTrue(vault.write("setup.bin", try Setup.trustedEncoder(includeProfileSalt: true).encode(setup)))
    }

    private func seedAccounts(_ accounts: [TsAccount], in vault: Sealed) throws {
        XCTAssertTrue(vault.write("tailscale.bin", try Setup.trustedEncoder().encode(TsAccounts(entries: accounts))))
    }

    private func savedSetup(in vault: Sealed) throws -> Setup {
        try Setup.trustedDecoder().decode(Setup.self, from: XCTUnwrap(vault.open("setup.bin")))
    }

    private func savedAccounts(in vault: Sealed) throws -> TsAccounts {
        try Setup.trustedDecoder().decode(TsAccounts.self, from: XCTUnwrap(vault.open("tailscale.bin")))
    }

    private func confirm(_ store: Store) async -> Bool {
        await withCheckedContinuation { continuation in
            store.confirmSetup { continuation.resume(returning: $0) }
        }
    }
}
