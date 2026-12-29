import XCTest

final class ExitCheckStateTests: XCTestCase {
    func testCancelledAttemptIsRefundedOnlyForItsEngine() {
        var state = ExitCheckState()
        state.update(engine: 1, routes: ["a": route("a")])
        for _ in 0..<5 {
            XCTAssertFalse(state.begin().isEmpty)
            state.cancelAttempt(engine: 1)
        }
        XCTAssertEqual(state.attempts, 0)
        _ = state.begin()
        state.update(engine: 2, routes: ["a": route("a")])
        _ = state.begin()
        state.cancelAttempt(engine: 1)
        XCTAssertEqual(state.attempts, 1)
        for _ in 0..<3 { _ = state.begin() }
        XCTAssertTrue(state.exhausted)
    }
    private func route(_ id: String, tag: String = "shared", owner: String = "owner") -> ExitRoute {
        ExitRoute(tag: tag, server: nil, route: Route(id: id), owner: owner)
    }

    func testSharedTunnelAndGenerationInvalidation() {
        var state = ExitCheckState()
        let routes = ["a": route("a"), "b": route("b")]
        state.update(engine: 1, routes: routes)
        let work = state.begin()
        XCTAssertEqual(Set(work.values.map(\.tag)), ["shared"])
        state.accept(["shared": "203.0.113.42"], engine: 1, routes: work)
        XCTAssertEqual(state.answers.count, 2)
        state.update(engine: 2, routes: routes)
        state.accept(["shared": "203.0.113.42"], engine: 1, routes: work)
        XCTAssertTrue(state.answers.isEmpty)
        XCTAssertEqual(state.attempts, 0)
    }

    func testAttemptLimitAndRouteOwnerChange() {
        var state = ExitCheckState()
        let old = ["a": route("a")]
        state.update(engine: 1, routes: old)
        for _ in 0..<4 { XCTAssertEqual(state.begin().count, 1) }
        XCTAssertTrue(state.exhausted)
        XCTAssertTrue(state.begin().isEmpty)
        let replacement = ["a": route("a", owner: "other")]
        state.update(engine: 1, routes: replacement)
        state.accept(["shared": "203.0.113.42"], engine: 1, routes: old)
        XCTAssertTrue(state.answers.isEmpty)
        XCTAssertTrue(state.exhausted)
        state.update(engine: nil, routes: [:])
        XCTAssertTrue(state.answers.isEmpty)
        state.update(engine: 1, routes: replacement)
        XCTAssertTrue(state.exhausted)
        state.update(engine: 2, routes: replacement)
        XCTAssertFalse(state.exhausted)
    }
    func testServerChangeRetiresOnlyItsAnswer() {
        var state = ExitCheckState()
        let old = ["a": route("a", tag: "a"), "b": route("b", tag: "b")]
        state.update(engine: 3, routes: old)
        let work = state.begin()
        state.accept(["a": "192.0.2.1", "b": "192.0.2.2"], engine: 3, routes: work)
        var changed = old
        changed["a"]?.server = Server(name: "new", host: "host", ip: "192.0.2.3", publicKey: "", load: 0)
        state.update(engine: 3, routes: changed)
        XCTAssertNil(state.answers["a"])
        XCTAssertEqual(state.answers["b"], "192.0.2.2")
        state.accept(["a": "192.0.2.4"], engine: 3, routes: old)
        XCTAssertNil(state.answers["a"])
    }

    func testRenameKeepsAnswerAndAcceptsAnInFlightAnswer() {
        var state = ExitCheckState()
        let old = ["a": route("a")]
        state.update(engine: 1, routes: old)
        let work = state.begin()
        var renamed = old
        renamed["a"]?.route.loc.country = "A new name"
        state.update(engine: 1, routes: renamed)
        state.accept(["shared": "192.0.2.1"], engine: 1, routes: work)
        XCTAssertEqual(state.answers["a"], "192.0.2.1")
        state.update(engine: 1, routes: old)
        XCTAssertEqual(state.answers["a"], "192.0.2.1")
        XCTAssertTrue(state.pending.isEmpty)
    }

    /// A failed first attempt is said at once, but only as final when no attempts remain.
    func testAFailedFirstAttemptSaysNoAnswerWhileAttemptsRemain() {
        var state = ExitCheckState()
        let routes = ["a": route("a")]
        state.update(engine: 1, routes: routes)
        XCTAssertEqual(state.line("a"), "Checking the exit…")
        let work = state.begin()
        state.accept([:], engine: 1, routes: work)
        XCTAssertEqual(state.attempts, 1)
        XCTAssertFalse(state.exhausted)
        XCTAssertEqual(state.line("a"), "No answer through this exit yet")
        for _ in 0..<3 {
            _ = state.begin()
            state.accept([:], engine: 1, routes: work)
        }
        XCTAssertTrue(state.exhausted)
        XCTAssertEqual(state.line("a"), "Couldn't check this exit's address")
    }

    /// Renaming an imported WireGuard server leaves its tunnel in place, so its exit answer still holds.
    func testRenamedImportedServerKeepsItsAnswerOnlyForTheSameTunnel() {
        let peer = WgPeer(name: "Old", privateKey: "k", address: ["10.0.0.2/32"], publicKey: "peer-key",
                          endpoint: "192.0.2.1:51820", allowedIps: ["0.0.0.0/0"])
        let server = Server(name: "Old", host: "192.0.2.1", ip: "", publicKey: "peer-key", load: 0)
        var imported = route("wg", tag: "r-wg")
        imported.server = server
        imported.route.wg = peer
        var state = ExitCheckState()
        state.update(engine: 1, routes: ["wg": imported])
        let work = state.begin()
        state.accept(["r-wg": "192.0.2.10"], engine: 1, routes: work)
        var renamed = imported
        renamed.server?.name = "New"
        renamed.route.wg?.name = "New"
        state.update(engine: 1, routes: ["wg": renamed])
        XCTAssertEqual(state.answers["wg"], "192.0.2.10")
        var live = server
        live.name = "New"
        XCTAssertTrue(sameExit(server, live))
        var otherHost = live
        otherHost.host = "192.0.2.2"
        XCTAssertFalse(sameExit(server, otherHost))
        var otherKey = live
        otherKey.publicKey = "other"
        XCTAssertFalse(sameExit(server, otherKey))
        XCTAssertFalse(sameExit(server, nil))
        let provider = Server(name: "Old", host: "host", ip: "192.0.2.3", publicKey: "key", load: 0)
        var renamedProvider = provider
        renamedProvider.name = "New"
        XCTAssertFalse(sameExit(provider, renamedProvider))
    }

    /// An offline Tailscale exit loses its old answer and gets one fresh round when its device returns.
    func testOfflineTailscaleExitDropsAnswerAndRetriesOnReturn() {
        var tsRoute = Route(id: "ts")
        tsRoute.tsExit = "100.64.0.9"
        let ts = ExitRoute(tag: Compiler.tsTag, server: Server(name: "exit", host: "100.64.0.9", ip: "", publicKey: "", load: 0),
                           route: tsRoute, owner: "owner")
        let a = route("a", tag: "a")
        let b = route("b", tag: "b")
        let routes = ["ts": ts, "a": a, "b": b]
        var state = ExitCheckState()
        state.update(engine: 1, routes: routes)
        let work = state.begin()
        state.accept([Compiler.tsTag: "192.0.2.9", "a": "192.0.2.1"], engine: 1, routes: work)
        XCTAssertEqual(state.answers["ts"], "192.0.2.9")
        for _ in 0..<3 { XCTAssertFalse(state.begin().isEmpty) }
        XCTAssertTrue(state.exhausted)
        state.update(engine: 1, routes: routes, offline: ["ts"])
        XCTAssertNil(state.answers["ts"])
        XCTAssertTrue(state.line("ts") == nil)
        XCTAssertTrue(state.exhausted)
        state.update(engine: 1, routes: routes, offline: [], online: ["ts"])
        XCTAssertFalse(state.exhausted)
        let retry = state.begin()
        XCTAssertEqual(Set(retry.keys), ["ts", "b"])
    }

    /// A route whose health check starts answering again after the exit budget ran out gets one more check.
    func testRecoveredRouteGetsOneMoreCheckAfterExhaustion() {
        let a = route("a", tag: "a")
        var state = ExitCheckState()
        state.update(engine: 1, routes: ["a": a])
        for _ in 0..<4 { XCTAssertFalse(state.begin().isEmpty) }
        XCTAssertTrue(state.exhausted)
        XCTAssertTrue(state.begin().isEmpty)
        state.update(engine: 1, routes: ["a": a], answering: ["a"])
        XCTAssertFalse(state.exhausted)
        XCTAssertEqual(state.begin()["a"]?.tag, "a")
        XCTAssertTrue(state.begin().isEmpty)
    }

    /// Only the route whose health just recovered gets one more try, and flipping again gives no endless retries.
    func testRecoveredRouteGetsOnlyItsOwnLastTry() {
        let routes = ["a": route("a", tag: "a"), "b": route("b", tag: "b")]
        var state = ExitCheckState()
        state.update(engine: 1, routes: routes)
        for _ in 0..<4 { XCTAssertFalse(state.begin().isEmpty) }
        XCTAssertTrue(state.exhausted)
        state.update(engine: 1, routes: routes, answering: ["a"])
        XCTAssertFalse(state.exhausted)
        XCTAssertEqual(Set(state.begin().keys), ["a"])
        XCTAssertTrue(state.begin().isEmpty)
        state.update(engine: 1, routes: routes, answering: [])
        state.update(engine: 1, routes: routes, answering: ["a"])
        XCTAssertTrue(state.exhausted)
        XCTAssertTrue(state.begin().isEmpty)
    }

    /// Back is the same Tailscale device explicitly online, not one that left the list or Tailscale starting.
    func testOfflineTailscaleExitIsBackOnlyWhenItsDeviceIsOnline() {
        var tsRoute = Route(id: "ts")
        tsRoute.tsExit = "100.64.0.9"
        let ts = ExitRoute(tag: Compiler.tsTag, server: Server(name: "exit", host: "100.64.0.9", ip: "", publicKey: "", load: 0),
                           route: tsRoute, owner: "owner")
        let routes = ["ts": ts]
        var state = ExitCheckState()
        state.update(engine: 1, routes: routes)
        for _ in 0..<4 { XCTAssertFalse(state.begin().isEmpty) }
        XCTAssertTrue(state.exhausted)
        state.update(engine: 1, routes: routes, offline: ["ts"], online: [])
        XCTAssertTrue(state.exhausted)
        // Device left the list, or Tailscale is Starting: no online device.
        state.update(engine: 1, routes: routes, offline: [], online: [])
        XCTAssertTrue(state.exhausted)
        XCTAssertTrue(state.begin().isEmpty)
        state.update(engine: 1, routes: routes, offline: [], online: ["other"])
        XCTAssertTrue(state.exhausted)
        state.update(engine: 1, routes: routes, offline: [], online: ["ts"])
        XCTAssertFalse(state.exhausted)
        XCTAssertTrue(state.begin()["ts"] != nil)
    }

    /// A late answer is published only for the live engine, the same route and while it is still online.
    func testADeviceComingOnlineIsAChangeOfItsOwn() {
        var state = ExitCheckState()
        state.update(engine: 1, routes: [:], online: [])
        XCTAssertTrue(state.online.isEmpty)
        state.update(engine: 1, routes: [:], online: ["nl"])
        XCTAssertEqual(state.online, ["nl"])
    }

    func testLateAnswerChecksLiveEngineRouteAndOfflineState() {
        var state = ExitCheckState()
        let old = ["a": route("a", tag: "a")]
        state.update(engine: 1, routes: old)
        let started = state.begin()["a"]!
        XCTAssertTrue(state.canPublish(started, engine: 1, liveEngine: 1, live: old["a"], offline: false))
        XCTAssertFalse(state.canPublish(started, engine: 1, liveEngine: 2, live: old["a"], offline: false), "another engine runs")
        XCTAssertFalse(state.canPublish(started, engine: 1, liveEngine: nil, live: old["a"], offline: false), "disconnected")
        XCTAssertFalse(state.canPublish(started, engine: 1, liveEngine: 1, live: nil, offline: false), "route gone")
        var moved = old["a"]!
        moved.server = Server(name: "new", host: "host", ip: "192.0.2.3", publicKey: "", load: 0)
        XCTAssertFalse(state.canPublish(started, engine: 1, liveEngine: 1, live: moved, offline: false), "route moved")
        var otherTag = old["a"]!
        otherTag.tag = "b"
        XCTAssertFalse(state.canPublish(started, engine: 1, liveEngine: 1, live: otherTag, offline: false), "tag changed")
        XCTAssertFalse(state.canPublish(started, engine: 1, liveEngine: 1, live: old["a"], offline: true), "Tailscale exit offline")
    }

    /// A Tailscale switch spoils only the ts routes checked in that round, and their try is kept.
    func testTailscaleSwitchSpoilsOnlyCheckedTsRoutesAndKeepsTheirTry() {
        var tsRoute = Route(id: "ts")
        tsRoute.tsExit = "100.64.0.9"
        let ts = ExitRoute(tag: Compiler.tsTag, server: Server(name: "exit", host: "100.64.0.9", ip: "", publicKey: "", load: 0),
                           route: tsRoute, owner: "owner")
        let a = route("a", tag: "a")
        XCTAssertTrue(ExitCheckState.spoiled(Compiler.tsTag, checked: ["a": a], switched: false).isEmpty)
        XCTAssertTrue(ExitCheckState.spoiled(Compiler.tsTag, checked: ["a": a], switched: true).isEmpty, "another exit isn't spoiled")
        XCTAssertEqual(ExitCheckState.spoiled(Compiler.tsTag, checked: ["ts": ts, "a": a], switched: true), ["ts"])

        var state = ExitCheckState()
        state.update(engine: 1, routes: ["ts": ts, "a": a])
        let work = state.begin()
        state.accept([Compiler.tsTag: "192.0.2.9", "a": "192.0.2.1"], engine: 1, routes: work)
        state.spoil(ExitCheckState.spoiled(Compiler.tsTag, checked: ["a": a], switched: true), engine: 1)
        XCTAssertEqual(state.answers["ts"], "192.0.2.9", "an answer from an earlier round stands")

        var only = ExitCheckState()
        only.update(engine: 1, routes: ["ts": ts])
        for _ in 0..<4 { XCTAssertFalse(only.begin().isEmpty) }
        XCTAssertTrue(only.exhausted)
        only.spoil(["ts"], engine: 1)
        XCTAssertFalse(only.exhausted)
        XCTAssertTrue(only.begin()["ts"] != nil)
        XCTAssertTrue(only.begin().isEmpty)
    }

}
