import CryptoKit
import XCTest

final class EffectiveKeyTests: XCTestCase {
    @MainActor
    func testRecoveryCompilerInputsKeepTheAppliedKeyOnlyForPrevious() async throws {
        let applied = setup("fixture-key-before")
        let previous = input(applied)
        try await withStore(applied) { store in
            try await replacePendingKey(in: store)
            let steps = Lifecycle.recovery(blocking: false, restricts: false, testChange: false)
            XCTAssertEqual(steps, [.previous, .denyAll])

            let current = input(store.setup)
            XCTAssertEqual(try tailscaleKeys(Compiler.compile(previous)), ["fixture-key-before"])
            XCTAssertEqual(try tailscaleKeys(Compiler.denyAll(Compiler.denyAllInput(current))), [])
            XCTAssertEqual(try tailscaleKeys(Compiler.compile(current)), ["fixture-key-after"])
        }
    }

    func testCompilerPausedSetupCarriesNoTailscaleKey() throws {
        var saved = setup("fixture-key-after")
        saved.apps = ["com.example.blocked": BLOCK]
        saved.prefs.killSwitch = true

        let paused = Compiler.pausedSetup(saved)
        XCTAssertEqual(try tailscaleKeys(Compiler.compile(input(saved))), ["fixture-key-after"])
        XCTAssertNil(paused.home.tsAuthKey)
        XCTAssertEqual(paused.apps["com.example.blocked"], BLOCK)
        XCTAssertEqual(try tailscaleKeys(Compiler.compile(input(paused))), [])
    }

    func testPauseSealUsesTheRecordedKeyRatherThanTheNewlySavedKey() throws {
        let record = Running.recorded(setup("fixture-key-before"))
        var saved = setup("fixture-key-after")
        saved.apps = ["com.example.blocked": BLOCK]
        saved.prefs.killSwitch = true
        let kept = try XCTUnwrap(Lifecycle.protected(record: record, linked: [], store: saved))
        let source = input(Sites.withDomain(kept, of: saved))
        let seal = Lifecycle.pausedSeal(source, desired: saved)

        XCTAssertEqual(seal.input.setup.apps["com.example.blocked"], BLOCK)
        XCTAssertEqual(seal.input.setup.home.tsAuthKey, "fixture-key-before")
        XCTAssertEqual(try tailscaleKeys(Compiler.compile(seal.input)), ["fixture-key-before"])
    }

    @MainActor
    func testRestartCompilesTheSavedPendingKeyButOmitsItAfterEnrollment() throws {
        let suite = "EffectiveKeyTests-\(UUID().uuidString)"
        let dir = FileManager.default.temporaryDirectory.appending(path: suite)
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        let storageKey = SymmetricKey(size: .bits256)
        let vault = Sealed(dir: dir, key: { storageKey })
        defer {
            defaults.removePersistentDomain(forName: suite)
            try? FileManager.default.removeItem(at: dir)
        }

        var saved = setup("fixture-key-after")
        saved.profileSalt = UUID().uuidString
        let encoder = Setup.trustedEncoder(includeProfileSalt: true)
        XCTAssertTrue(vault.write("setup.bin", try encoder.encode(saved)))
        let beforeRestart = Store(dir: dir, vault: vault, defaults: defaults)
        XCTAssertNotNil(beforeRestart.issueTailscaleKeyForConnect())

        let reopened = Store(dir: dir, vault: vault, defaults: defaults)
        XCTAssertNil(reopened.currentTailscaleKeyProof)
        XCTAssertEqual(try tailscaleKeys(Compiler.compile(input(reopened.setup))), ["fixture-key-after"])

        // The key can still be on disk while enrollment waits for cleanup.
        saved.home.tsEnrolled = "fixture-enrollment"
        XCTAssertTrue(vault.write("setup.bin", try encoder.encode(saved)))
        let enrolled = Store(dir: dir, vault: vault, defaults: defaults)
        XCTAssertEqual(enrolled.setup.home.tsAuthKey, "fixture-key-after")
        XCTAssertEqual(try tailscaleKeys(Compiler.compile(input(enrolled.setup))), [nil])
    }

    @MainActor
    func testPriorSealedCopyUsesItsOwnKeyOnlyWhileTheSetupStampMatches() async throws {
        try await withStore(setup("fixture-key-before")) { store in
            let before = store.setupStamp
            let config = try Compiler.compile(input(store.setup))
            let sealed = try XCTUnwrap(SealedPolicy.encode(config, owner: 501, setup: before))
            XCTAssertTrue(SealedPolicy.accepts(sealed, appStarted: false))
            let copy = try XCTUnwrap(SealedPolicy.decode(sealed))
            let stamp = try XCTUnwrap(SetupStamp.of(sealed: sealed))

            @MainActor func selectedKeys(hasFallback: Bool) throws -> [String?]? {
                switch SetupStamp.unattended(sealed: stamp, fallbackCopy: copy.fallback,
                                            noted: .stamp(store.setupStamp), hasFallback: hasFallback) {
                case .sealed: try tailscaleKeys(copy.config)
                case .fallback: try tailscaleKeys(Compiler.staleFallback(store.setup, selfPattern: "", apps: [:]))
                case .refused: nil
                }
            }

            XCTAssertEqual(try selectedKeys(hasFallback: true), ["fixture-key-before"])
            try await replacePendingKey(in: store)
            XCTAssertNotEqual(store.setupStamp, before)
            XCTAssertEqual(try selectedKeys(hasFallback: true), [])
            XCTAssertNil(try selectedKeys(hasFallback: false))
        }
    }

    @MainActor
    private func replacePendingKey(in store: Store) async throws {
        let replacement = "fixture-key-after"
        store.update {
            let applied = $0.applyTailscaleCredentials(url: $0.home.tsControlUrl, key: replacement, pastedKey: true)
            XCTAssertTrue(applied)
        }
        let saved = await withCheckedContinuation { wait in store.confirmSetup { wait.resume(returning: $0) } }
        XCTAssertTrue(saved)
        XCTAssertEqual(store.setup.home.tsAuthKey, replacement)
    }

    @MainActor
    private func withStore(_ setup: Setup, _ check: (Store) async throws -> Void) async throws {
        let suite = "EffectiveKeyTests-\(UUID().uuidString)"
        let dir = FileManager.default.temporaryDirectory.appending(path: suite)
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        let key = SymmetricKey(size: .bits256)
        let vault = Sealed(dir: dir, key: { key })
        defer {
            defaults.removePersistentDomain(forName: suite)
            try? FileManager.default.removeItem(at: dir)
        }
        var saved = setup
        saved.profileSalt = UUID().uuidString
        XCTAssertTrue(vault.write("setup.bin", try Setup.trustedEncoder(includeProfileSalt: true).encode(saved)))
        try await check(Store(dir: dir, vault: vault, defaults: defaults))
    }

    private func setup(_ key: String) -> Setup {
        var setup = Setup(routes: [], defaultRoute: DIRECT)
        setup.home.tailscale = true
        setup.home.tsAuthKey = key
        return setup
    }

    private func input(_ setup: Setup) -> Compiler.Input {
        Compiler.Input(setup: setup, links: [:], apps: ["com.example.blocked": ["^/blocked$"]], selfPattern: "")
    }

    /// An empty array means no Tailscale endpoint. A nil entry means an endpoint without an auth key.
    private func tailscaleKeys(_ json: String) throws -> [String?] {
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])
        let endpoints = object["endpoints"] as? [[String: Any]] ?? []
        return endpoints.filter { $0["type"] as? String == "tailscale" }.map { $0["auth_key"] as? String }
    }
}
