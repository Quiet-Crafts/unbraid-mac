import XCTest

final class RunStateTests: XCTestCase {
    func testLocalTailscaleNameChangesOnlyEffectiveRevision() throws {
        for active in [false, true] {
            var legacy = Setup()
            legacy.home.tailscale = active
            let portable = JSONEncoder()
            portable.outputFormatting = [.sortedKeys]
            let data = try portable.encode(legacy)
            let legacyHash = Running.fingerprint(String(decoding: data, as: UTF8.self))
            XCTAssertEqual(RunState.revision(legacy), legacyHash)
            XCTAssertEqual(Running.digest(legacy), legacyHash)
            var defaultName = legacy
            defaultName.localTailscaleName = "unbraid"
            XCTAssertEqual(RunState.revision(defaultName), legacyHash)
            XCTAssertEqual(Running.digest(defaultName), legacyHash)

            var changed = legacy
            changed.localTailscaleName = "synthetic-node"
            XCTAssertEqual(RunState.revision(changed) != legacyHash, active)
            XCTAssertEqual(Running.digest(changed) != legacyHash, active)
        }
    }

    /// The new app can still notice that an older reader dropped the name: the setup an older build would have run
    /// (same bytes without the name) never has the revision of the named one while Tailscale is on.
    func testSetupWithTheNameDroppedIsNotTakenForTheNamedApplied() throws {
        var named = Setup()
        named.home.tailscale = true
        named.localTailscaleName = "synthetic-node"
        let bytes = try Setup.trustedEncoder(includeProfileSalt: true).encode(named)
        // A named setup is format 11 (D-8c): a reader that can't keep the name refuses it instead of dropping it.
        XCTAssertThrowsError(try SavedDecoding.$strict.withValue(true) { try JSONDecoder().decode(Setup.self, from: bytes) })
        var dropped = named
        dropped.localTailscaleName = nil
        XCTAssertNotEqual(RunState.revision(dropped), RunState.revision(named))
        let droppedDigest = try XCTUnwrap(Running.digest(dropped))
        let namedDigest = try XCTUnwrap(Running.digest(named))
        XCTAssertNotEqual(droppedDigest, namedDigest)
    }

    func testLocalTailscaleNameCannotResealAnOlderPause() {
        var applied = Setup()
        applied.home.tailscale = true
        var desired = applied
        desired.localTailscaleName = "synthetic-node"
        XCTAssertFalse(Running.maySealPausedHostname(applied, desired: desired))
        XCTAssertFalse(Running.maySealPausedHostname(desired, desired: applied))
        XCTAssertTrue(Running.maySealPausedHostname(desired, desired: desired))
        applied.home.tailscale = false
        XCTAssertTrue(Running.maySealPausedHostname(applied, desired: desired))
    }

    func testMacOSTurnOffHasItsOwnStatus() {
        XCTAssertEqual(RunState.OffStatus(error: RunState.macOSTurnOffBanner).title, "Turned off by macOS")
    }

    func testOffStatusKeepsOrdinaryOffAndGenuineFailuresDistinct() {
        XCTAssertEqual(RunState.OffStatus(error: nil).title, "VPN off")
        XCTAssertEqual(RunState.OffStatus(error: "Could not connect").title, "Connection failed")
    }

    func testInterimAndItsRecoveryDoNotApplyOrClearRefusal() {
        var state = RunState()
        var before = Setup()
        before.apps["app"] = DIRECT
        state.committed(revision: RunState.revision(before), setup: before, fresh: true)
        var wanted = before
        wanted.apps["app"] = "nl"
        let revision = RunState.revision(wanted)
        state.committed(revision: revision, setup: wanted, fresh: true, interim: true)
        XCTAssertEqual(state.appliedSetup, before)
        XCTAssertNotEqual(state.applied, revision)
        state.refused(revision: revision, setup: wanted)
        let failed = state
        state.committed(revision: revision, setup: wanted, fresh: true, interim: true)
        XCTAssertEqual(state, failed, "restoring the interim must not turn it into an applied setup")
        state.committed(revision: revision, setup: wanted, fresh: true)
        XCTAssertEqual(state.appliedSetup, wanted)
        XCTAssertEqual(state.applied, revision)
        XCTAssertNil(state.refused)
    }

    func testInterimProfileSwitchWaitsAndCanRollBackAfterRefusal() throws {
        var before = Setup()
        before.apps["app"] = DIRECT
        before.saveAs("Home")
        before.profiles.append(Profile(name: "Trip", defaultRoute: "nl", apps: ["app": BLOCK]))
        var wanted = before
        wanted.beginProfileSwitch("Trip", id: UUID(), running: before, engine: "old-engine")
        let pending = try XCTUnwrap(wanted.pendingSwitch)
        var state = RunState()
        state.committed(revision: RunState.revision(before), setup: before, fresh: true)
        state.committed(revision: RunState.revision(wanted), setup: wanted, fresh: true, interim: true)
        XCTAssertEqual(pending.decide(current: wanted, running: nil, refused: state.refusedSetup, standIn: state.standIn, stopped: false), .waiting)
        state.refused(revision: RunState.revision(wanted), setup: wanted)
        XCTAssertEqual(pending.decide(current: wanted, running: nil, refused: state.refusedSetup, standIn: state.standIn, stopped: false), .refused)
        pending.rollback(&wanted, fallback: try XCTUnwrap(state.appliedSetup))
        XCTAssertEqual(wanted.profile, "Home")
        XCTAssertEqual(wanted.apps["app"], DIRECT)
    }

    func testTemporaryRoutesDoNotCountAsProtection() {
        var setup = Setup()
        setup.defaultRoute = DIRECT
        setup.apps = ["app": DIRECT]
        setup.routes = [Route(id: "nl"), Route(id: "us")]
        setup.testing = ["nl"]
        var state = RunState()
        state.committed(revision: RunState.revision(setup), setup: setup, fresh: true)
        XCTAssertEqual(state.protection(blocked: []), false)
        setup.apps["app"] = "nl"
        state.committed(revision: RunState.revision(setup), setup: setup, fresh: false)
        XCTAssertEqual(state.protection(blocked: []), true)
        XCTAssertEqual(state.protection(blocked: ["nl"]), false)
    }
    func testTailscaleExitOnlyProtectsWhileRunning() {
        let exit = Route(id: "ts", tsExit: "100.64.0.2")
        var setup = Setup(routes: [exit], defaultRoute: exit.id, apps: ["blocked": BLOCK])
        setup.prefs.killSwitch = true
        var state = RunState()
        state.committed(revision: RunState.revision(setup), setup: setup, fresh: true)
        XCTAssertEqual(state.protection(blocked: []), false)
        for backend in ["NeedsLogin", "NeedsMachineAuth", "Starting", "Stopped"] {
            XCTAssertEqual(state.protection(blocked: [], tailscale: TailscaleStatus(backend)), false, backend)
        }
        XCTAssertEqual(state.protection(blocked: [], tailscale: TailscaleStatus("Running")), true)
        XCTAssertEqual(state.protection(blocked: [exit.id], tailscale: .connected), false)

        setup.routes.append(Route(id: "other"))
        setup.sites["example.org"] = "other"
        state.committed(revision: RunState.revision(setup), setup: setup, fresh: true)
        XCTAssertEqual(state.protection(blocked: [], tailscale: .stopped), true)
    }

    func testStandInsKeepTheLastAppliedSetupForRollback() {
        var state = RunState()
        let setup = Setup(), revision = RunState.revision(setup)
        state.committed(revision: revision, setup: setup, fresh: true)
        for transition: (inout RunState) -> Void in [
            { $0.deniedAll() }, { $0.pausedBlocking() }, { $0.fallback() }, { $0.foreign() }
        ] {
            transition(&state)
            XCTAssertNotEqual(state.standIn, .none)
            XCTAssertEqual(state.applied, revision)
            XCTAssertEqual(state.appliedSetup, setup)
        }
        state.stopped()
        XCTAssertEqual(state.standIn, .none)
        XCTAssertEqual(state.appliedSetup, setup)
    }

    func testEachStandInAndCommit() {
        var state = RunState()
        state.deniedAll(); XCTAssertEqual(state.standIn, .denyAll)
        state.pausedBlocking(); XCTAssertEqual(state.standIn, .pause)
        state.fallback(); XCTAssertEqual(state.standIn, .fallback)
        state.foreign(); XCTAssertEqual(state.standIn, .foreign)
        XCTAssertNil(state.applied); XCTAssertNil(state.appliedSetup)
        let setup = Setup(), revision = RunState.revision(setup)
        state.committed(revision: revision, setup: setup, fresh: true)
        XCTAssertEqual(state.standIn, .none)
        XCTAssertEqual(state.applied, revision)
    }

    func testRefusalAndStoreMovement() {
        var state = RunState()
        state.refused(revision: "a")
        state.storeMoved(to: "a")
        XCTAssertEqual(state.refused, "a")
        state.storeMoved(to: "b")
        XCTAssertNil(state.refused)
        state.refused(revision: "b")
        state.committed(revision: "a", setup: Setup(), fresh: false)
        XCTAssertEqual(state.refused, "b")
        state.committed(revision: "b", setup: Setup(), fresh: true)
        XCTAssertNil(state.refused)
    }

    func testOnlyFreshEnginesIncrement() {
        var state = RunState()
        let setup = Setup(), revision = RunState.revision(setup)
        state.committed(revision: revision, setup: setup, fresh: true)
        state.deniedAll(); state.pausedBlocking(); state.fallback(); state.foreign(); state.stopped()
        state.refused(revision: revision); state.storeMoved(to: "other")
        XCTAssertEqual(state.engineStarts, 0)
        state.freshEngine(); state.freshEngine()
        XCTAssertEqual(state.engineStarts, 2)
    }

    func testSetupRevisionIsStableAndChangesWithSetup() {
        var first = Setup()
        first.apps = ["b": "nl", "a": "direct"]
        var reordered = first
        reordered.apps = ["a": "direct", "b": "nl"]
        XCTAssertEqual(RunState.revision(first), RunState.revision(reordered))
        reordered.apps["a"] = "nl"
        XCTAssertNotEqual(RunState.revision(first), RunState.revision(reordered))
    }
}
