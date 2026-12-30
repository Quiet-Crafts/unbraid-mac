import XCTest

private actor ProbeCalls {
    var active = 0
    var peak = 0
    var calls: [String: [String]] = [:]
    func start(_ tag: String, _ host: String) {
        active += 1; peak = max(peak, active)
        calls[tag, default: []].append(host)
    }
    func finish() { active -= 1 }
}

private actor ExitGate {
    private var started = false
    private var waiters: [CheckedContinuation<Void, Never>] = []
    func start() {
        started = true
        for waiter in waiters { waiter.resume() }
        waiters.removeAll()
    }
    func waitStarted() async {
        if started { return }
        await withCheckedContinuation { waiters.append($0) }
    }
}

private actor ExitLog {
    private var seen = Set<String>()
    private var values: [String: String] = [:]
    func report(_ tag: String, _ ip: String?) {
        seen.insert(tag)
        if let ip { values[tag] = ip }
    }
    func has(_ tag: String) -> Bool { seen.contains(tag) }
    func all() -> [String: String?] { Dictionary(uniqueKeysWithValues: seen.map { ($0, values[$0]) }) }
}

final class ExitProbeTests: XCTestCase {
    func testProbeSessionHasAResourceDeadline() {
        let session = Probe.session(tag: "test", probe: (port: 1, password: "test"))
        defer { session.invalidateAndCancel() }
        XCTAssertEqual(session.configuration.timeoutIntervalForResource, 45)
        XCTAssertEqual(session.configuration.timeoutIntervalForRequest, 15)
    }

    func testConcurrencyAndFallback() async {
        let calls = ProbeCalls()
        let tags = Set((0..<9).map(String.init))
        let answers = await ExitProbe.ask(tags) { tag, host in
            await calls.start(tag, host)
            try? await Task.sleep(for: .milliseconds(10))
            await calls.finish()
            return host == ExitProbe.hosts[1] ? "192.0.2.1" : nil
        }
        let peak = await calls.peak
        let seen = await calls.calls
        XCTAssertEqual(answers.count, 9)
        XCTAssertLessThanOrEqual(peak, 4)
        XCTAssertEqual(seen.count, 9)
        for hosts in seen.values { XCTAssertEqual(hosts, ExitProbe.hosts) }
    }

    func testDeadlineCoversBothHosts() async {
        let calls = ProbeCalls()
        // The first host answers at once with nothing, the second only after the deadline: one deadline covers both,
        // without depending on how fast the machine running the tests is.
        let answers = await ExitProbe.ask(["one"], timeout: .milliseconds(200)) { tag, host in
            await calls.start(tag, host)
            guard host == ExitProbe.hosts[1] else { await calls.finish(); return nil }
            do { try await Task.sleep(for: .seconds(5)) } catch { await calls.finish(); return nil }
            await calls.finish()
            return "192.0.2.1"
        }
        let hosts = await calls.calls["one"]
        XCTAssertTrue(answers.isEmpty)
        XCTAssertEqual(hosts, ExitProbe.hosts)
    }

    /// The fast tunnel's answer reaches its callback while the slow one is still being asked.
    func testAFastTunnelReportsWhileAnotherWaits() async {
        let gate = ExitGate()
        let log = ExitLog()
        let round = Task {
            await ExitProbe.ask(["slow", "fast"], request: { tag, _ in
                if tag == "slow" {
                    await gate.start()
                    do { try await Task.sleep(for: .seconds(30)) } catch { return nil }
                    return nil
                }
                await gate.waitStarted()
                return "192.0.2.1"
            }, report: { tag, ip in await log.report(tag, ip) })
        }
        let deadline = ContinuousClock.now + .seconds(2)
        while !(await log.has("fast")) && ContinuousClock.now < deadline {
            try? await Task.sleep(for: .milliseconds(10))
        }
        let fast = await log.has("fast")
        let slow = await log.has("slow")
        let answers = await log.all()
        round.cancel()
        _ = await round.value
        XCTAssertTrue(fast, "the fast tunnel's answer is published before the slow one ends")
        XCTAssertFalse(slow)
        XCTAssertEqual(answers["fast"] ?? nil, "192.0.2.1")
    }

    /// A cancelled round reports nothing.
    func testACancelledRoundReportsNothing() async {
        let gate = ExitGate()
        let log = ExitLog()
        let round = Task {
            await ExitProbe.ask(["slow"], request: { _, _ in
                await gate.start()
                do { try await Task.sleep(for: .seconds(30)) } catch { return nil }
                return "192.0.2.1"
            }, report: { tag, ip in await log.report(tag, ip) })
        }
        await gate.waitStarted()
        round.cancel()
        let complete = await round.value
        let reports = await log.all()
        XCTAssertFalse(complete)
        XCTAssertTrue(reports.isEmpty, "a cancelled round reports nothing")
    }
}
